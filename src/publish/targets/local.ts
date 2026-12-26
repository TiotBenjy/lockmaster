import { createHash, randomBytes } from 'node:crypto';
import { constants, type Dirent } from 'node:fs';
import {
  type FileHandle,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  symlink,
  unlink,
} from 'node:fs/promises';
import { dirname, join, sep } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import { assertPublishedPath, resolvePublishedLink } from '#storage/paths.js';
import type { InventoryEntry, PackageFile, PublishTarget, PutPackageOutcome } from './types.js';

// Cible `local` (ADR-0003) : dossier du même hôte (ou volume partagé) que nginx sert en lecture seule.
// Écritures : fichier temporaire caché (O_EXCL, O_NOFOLLOW), fsync, puis lien dur (fichiers de paquets :
// link() échoue si la cible existe, donc jamais d'écrasement) ou renommage (génération, zone privée,
// état), dossier synchronisé. Bascule : lien temporaire puis rename. Aucun dossier traversé ne peut être
// un lien symbolique (sinon TARGET_DRIFT) : un lien planté sur la cible ne fait jamais écrire ni supprimer
// ailleurs. Les liens publiés sont relatifs et restent sous public/ (resolvePublishedLink). Les fichiers
// sont créés en 0640 et les dossiers en 0750 : nginx lit par le groupe (docs/02 §3.8).

const FILE_MODE = 0o640;
const DIR_MODE = 0o750;
const STATE_FILE = '.lockmaster-target.json';

const drift = (reason: string) => new LockmasterError('TARGET_DRIFT', `cible locale : ${reason}`);
const errno = (error: unknown) => (error as NodeJS.ErrnoException).code;
const tmpName = () => `.tmp-${randomBytes(12).toString('hex')}`;

async function fsyncDirectory(dir: string): Promise<void> {
  const handle = await open(dir, constants.O_RDONLY | constants.O_DIRECTORY);
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeAll(handle: FileHandle, chunk: Uint8Array): Promise<void> {
  let offset = 0;
  while (offset < chunk.length) offset += (await handle.write(chunk, offset, chunk.length - offset)).bytesWritten;
}

async function createExclusive(path: string): Promise<FileHandle> {
  return open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, FILE_MODE);
}

/** Écrit `data` dans un fichier temporaire du dossier de `path`, puis le renomme sur `path`. */
async function writeReplacing(path: string, data: Uint8Array): Promise<void> {
  const temporary = join(dirname(path), tmpName());
  const handle = await createExclusive(temporary);
  try {
    await writeAll(handle, data);
    await handle.sync();
  } catch (error) {
    await handle.close();
    await unlink(temporary).catch(() => undefined);
    throw error;
  }
  await handle.close();
  await rename(temporary, path);
}

async function sha256OfFile(path: string): Promise<string> {
  const hash = createHash('sha256');
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    for await (const chunk of handle.createReadStream()) hash.update(chunk as Buffer);
  } finally {
    await handle.close().catch(() => undefined);
  }
  return hash.digest('hex');
}

export interface LocalTargetOptions {
  name: string;
  /** Racine de la cible (public/, private/ et .lockmaster-target.json dessous). */
  root: string;
}

export class LocalTarget implements PublishTarget {
  readonly name: string;
  readonly #root: string;
  readonly #public: string;
  readonly #private: string;

  constructor(options: LocalTargetOptions) {
    this.name = options.name;
    this.#root = options.root;
    this.#public = join(options.root, 'public');
    this.#private = join(options.root, 'private');
  }

  /** Vérifie (et crée si `create`) chaque dossier de `relative` sous `base`, qui ne doit pas être un lien. */
  async #directories(base: string, relative: string, create: boolean): Promise<void> {
    let current = base;
    for (const segment of relative.split('/').slice(0, -1)) {
      current = join(current, segment);
      try {
        if (!(await lstat(current)).isDirectory()) throw drift(`${segment} n'est pas un dossier`);
      } catch (error) {
        if (errno(error) !== 'ENOENT' || !create) throw error;
        await mkdir(current, { mode: DIR_MODE });
        await fsyncDirectory(dirname(current));
      }
    }
  }

  async prepare(): Promise<void> {
    if (!(await lstat(this.#root)).isDirectory()) throw drift("la racine n'est pas un dossier");
    for (const dir of [this.#public, this.#private]) {
      try {
        if (!(await lstat(dir)).isDirectory()) throw drift(`${dir} n'est pas un dossier`);
      } catch (error) {
        if (errno(error) !== 'ENOENT') throw error;
        await mkdir(dir, { mode: DIR_MODE });
        await fsyncDirectory(this.#root);
      }
    }
  }

  async putPackage(file: PackageFile, signal?: AbortSignal): Promise<PutPackageOutcome> {
    assertPublishedPath(file.path);
    await this.#directories(this.#public, file.path, true);
    const final = join(this.#public, file.path);
    const existing = await this.#existingPackage(final, file);
    if (existing !== null) return existing;
    const temporary = join(dirname(final), tmpName());
    try {
      await this.#writeVerified(temporary, file, signal);
      try {
        await link(temporary, final);
      } catch (error) {
        if (errno(error) !== 'EEXIST') throw error;
        // Écrit entre-temps par un autre envoi : même règle que s'il avait été là avant.
        const raced = await this.#existingPackage(final, file);
        if (raced === null) throw error;
        return raced;
      }
      await fsyncDirectory(dirname(final));
      return 'written';
    } finally {
      await unlink(temporary).catch(() => undefined);
    }
  }

  async #existingPackage(final: string, file: PackageFile): Promise<PutPackageOutcome | null> {
    let stats: Awaited<ReturnType<typeof lstat>>;
    try {
      stats = await lstat(final);
    } catch (error) {
      if (errno(error) === 'ENOENT') return null;
      throw error;
    }
    if (stats.isFile() && stats.size === file.size && (await sha256OfFile(final)) === file.sha256) return 'present';
    throw new LockmasterError('TARGET_FILE_CONFLICT', `fichier de paquet différent déjà présent : ${file.path}`);
  }

  /** Écrit le flux en le hachant (SEC-25) ; s'arrête dès qu'il dépasse la taille annoncée. */
  async #writeVerified(temporary: string, file: PackageFile, signal?: AbortSignal): Promise<void> {
    const hash = createHash('sha256');
    let size = 0;
    const handle = await createExclusive(temporary);
    try {
      for await (const chunk of file.open()) {
        signal?.throwIfAborted();
        size += chunk.length;
        if (size > file.size) break;
        hash.update(chunk);
        await writeAll(handle, chunk);
      }
      if (size !== file.size || hash.digest('hex') !== file.sha256) {
        throw new LockmasterError('TARGET_CONTENT_MISMATCH', `contenu différent de celui annoncé : ${file.path}`);
      }
      await handle.sync();
    } finally {
      await handle.close();
    }
  }

  async putGeneration(directory: string, files: ReadonlyMap<string, Uint8Array>, signal?: AbortSignal): Promise<void> {
    assertPublishedPath(directory);
    for (const path of files.keys()) assertPublishedPath(`${directory}/${path}`);
    await this.#directories(this.#public, directory, true);
    const final = join(this.#public, directory);
    if (
      await lstat(final).then(
        () => true,
        (error) => (errno(error) === 'ENOENT' ? false : Promise.reject(error)),
      )
    ) {
      throw new LockmasterError('TARGET_GENERATION_EXISTS', `génération déjà présente : ${directory}`);
    }
    const staging = join(dirname(final), tmpName());
    await mkdir(staging, { mode: DIR_MODE });
    try {
      for (const [path, data] of [...files].sort(([a], [b]) => (a < b ? -1 : 1))) {
        signal?.throwIfAborted();
        await this.#directories(staging, path, true);
        const handle = await createExclusive(join(staging, path));
        try {
          await writeAll(handle, data);
          await handle.sync();
        } finally {
          await handle.close();
        }
      }
      await fsyncDirectory(staging);
      await rename(staging, final);
      await fsyncDirectory(dirname(final));
    } catch (error) {
      await rm(staging, { recursive: true, force: true });
      throw error;
    }
  }

  async switchLink(linkPath: string, target: string): Promise<void> {
    resolvePublishedLink(linkPath, target);
    await this.#directories(this.#public, linkPath, true);
    const final = join(this.#public, linkPath);
    if ((await this.readLink(linkPath)) === target) return;
    const temporary = join(dirname(final), tmpName());
    await symlink(target, temporary);
    try {
      await rename(temporary, final);
    } catch (error) {
      await unlink(temporary).catch(() => undefined);
      throw error;
    }
    await fsyncDirectory(dirname(final));
  }

  async writePublic(path: string, data: Uint8Array): Promise<void> {
    assertPublishedPath(path);
    await this.#directories(this.#public, path, true);
    const final = join(this.#public, path);
    const stats = await lstat(final).catch((error) => (errno(error) === 'ENOENT' ? null : Promise.reject(error)));
    if (stats !== null && !stats.isFile()) throw drift(`${path} n'est pas un fichier`);
    await writeReplacing(final, data);
    await fsyncDirectory(dirname(final));
  }

  async readLink(linkPath: string): Promise<string | null> {
    assertPublishedPath(linkPath);
    await this.#directories(this.#public, linkPath, false).catch((error) =>
      errno(error) === 'ENOENT' ? undefined : Promise.reject(error),
    );
    const final = join(this.#public, linkPath);
    try {
      if (!(await lstat(final)).isSymbolicLink()) throw drift(`${linkPath} n'est pas un lien`);
      return await readlink(final);
    } catch (error) {
      if (errno(error) === 'ENOENT') return null;
      throw error;
    }
  }

  async readPublic(path: string): Promise<Uint8Array | null> {
    assertPublishedPath(path);
    let resolved: string;
    try {
      resolved = await realpath(join(this.#public, path));
    } catch (error) {
      if (errno(error) === 'ENOENT') return null;
      throw error;
    }
    const root = await realpath(this.#public);
    if (!resolved.startsWith(root + sep)) throw drift(`${path} désigne un fichier hors de public/`);
    if (!(await lstat(resolved)).isFile()) return null;
    return new Uint8Array(await readFile(resolved));
  }

  async writePrivate(files: ReadonlyMap<string, Uint8Array>): Promise<void> {
    for (const path of files.keys()) assertPublishedPath(path);
    for (const [path, data] of files) {
      await this.#directories(this.#private, path, true);
      await writeReplacing(join(this.#private, path), data);
      await fsyncDirectory(dirname(join(this.#private, path)));
    }
    for (const path of (await this.#walk(this.#private, '')).filter((entry) => entry.kind !== 'directory')) {
      if (!files.has(path.path)) await rm(join(this.#private, path.path), { force: true });
    }
  }

  async readPrivate(): Promise<Map<string, Uint8Array>> {
    const result = new Map<string, Uint8Array>();
    for (const entry of await this.#walk(this.#private, '')) {
      if (entry.kind === 'directory') continue;
      if (entry.kind !== 'file') throw drift(`entrée inattendue dans private/ : ${entry.path}`);
      result.set(entry.path, new Uint8Array(await readFile(join(this.#private, entry.path), { flag: 'r' })));
    }
    return result;
  }

  async writeState(state: Uint8Array): Promise<void> {
    await writeReplacing(join(this.#root, STATE_FILE), state);
    await fsyncDirectory(this.#root);
  }

  async readState(): Promise<Uint8Array | null> {
    try {
      const handle = await open(join(this.#root, STATE_FILE), constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        return new Uint8Array(await handle.readFile());
      } finally {
        await handle.close();
      }
    } catch (error) {
      if (errno(error) === 'ENOENT') return null;
      throw error;
    }
  }

  async remove(paths: readonly string[]): Promise<void> {
    for (const path of paths) assertPublishedPath(path);
    for (const path of paths) {
      try {
        await this.#directories(this.#public, path, false);
      } catch (error) {
        if (errno(error) === 'ENOENT') continue;
        throw error;
      }
      await rm(join(this.#public, path), { recursive: true, force: true });
    }
  }

  async inventory(prefix: string): Promise<InventoryEntry[]> {
    assertPublishedPath(prefix);
    try {
      await this.#directories(this.#public, `${prefix}/x`, false);
    } catch (error) {
      if (errno(error) === 'ENOENT') return [];
      throw error;
    }
    return this.#walk(this.#public, prefix);
  }

  /** Parcours sans suivre les liens ; chemins relatifs à `base`. */
  async #walk(base: string, prefix: string): Promise<InventoryEntry[]> {
    const result: InventoryEntry[] = [];
    const pending = [prefix];
    while (pending.length > 0) {
      const relative = pending.pop() ?? '';
      let entries: Dirent[];
      try {
        entries = await readdir(join(base, relative), { withFileTypes: true });
      } catch (error) {
        if (errno(error) === 'ENOENT') continue;
        throw error;
      }
      for (const entry of entries) {
        const path = relative === '' ? entry.name : `${relative}/${entry.name}`;
        if (entry.isDirectory()) {
          result.push({ path, kind: 'directory' });
          pending.push(path);
        } else if (entry.isSymbolicLink()) {
          result.push({ path, kind: 'link', linkTarget: await readlink(join(base, path)) });
        } else {
          result.push({ path, kind: entry.isFile() ? 'file' : 'other' });
        }
      }
    }
    return result.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  }
}
