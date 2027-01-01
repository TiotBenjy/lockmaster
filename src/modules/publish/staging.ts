import { createHash, randomBytes } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readdir, rename, rm } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import { assertPublishedPath } from '#storage/paths.js';

// Générations construites dans data/staging/ (ADR-0003, étape 1). Une génération y est écrite une fois,
// signée et vérifiée, et y reste tant qu'elle est conservée : la resynchronisation d'une cible la relit
// au lieu de la reconstruire (sinon deux cibles auraient deux « génération N » signées à des dates
// différentes). Seul src/modules/publish/ écrit ici. Les fichiers sont privés à l'application (0600, 0700).

const FILE_MODE = 0o600;
const DIR_MODE = 0o700;

/** Dossier de staging d'une génération : `<staging>/<chemin publié de la génération>`. */
export function stagedDirectory(stagingDir: string, generationDirectory: string): string {
  assertPublishedPath(generationDirectory);
  return join(stagingDir, generationDirectory);
}

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

async function writeNewFile(path: string, data: Uint8Array): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: DIR_MODE });
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;
  const handle = await open(path, flags, FILE_MODE);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

/**
 * Écrit les fichiers dans un dossier temporaire voisin puis le renomme : une génération en staging est
 * complète ou absente. Refuse d'écraser une génération déjà en staging.
 */
export async function writeStaged(directory: string, files: ReadonlyMap<string, Uint8Array>): Promise<void> {
  for (const path of files.keys()) assertPublishedPath(path);
  if (await exists(directory)) {
    throw new LockmasterError('PUBLISH_STAGING_EXISTS', 'génération déjà présente en staging');
  }
  await mkdir(dirname(directory), { recursive: true, mode: DIR_MODE });
  const temporary = join(dirname(directory), `.tmp-${randomBytes(12).toString('hex')}`);
  try {
    for (const [path, data] of files) await writeNewFile(join(temporary, path), data);
    await rename(temporary, directory);
  } catch (error) {
    await rm(temporary, { recursive: true, force: true });
    throw error;
  }
}

async function readFileNoFollow(path: string): Promise<Uint8Array> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    return new Uint8Array(await handle.readFile());
  } finally {
    await handle.close();
  }
}

const sha256Hex = (data: string | Uint8Array) => createHash('sha256').update(data).digest('hex');

/**
 * Empreinte de l'ensemble des fichiers d'une génération, quel que soit le format du dépôt. Chemins triés par
 * unité de code (ordre fixe, sans locale) ; le JSON délimite chaque champ, donc deux listes différentes ne
 * donnent jamais le même texte.
 */
export function stagedFilesDigest(files: ReadonlyMap<string, Uint8Array>): string {
  const paths = [...files.keys()].sort();
  const digests = paths.map((path) => [path, sha256Hex(files.get(path) ?? new Uint8Array())]);
  return sha256Hex(JSON.stringify(digests));
}

/** Relit un fichier d'une génération en staging (`InRelease`) ; null s'il n'y est pas. */
export async function readStagedFile(directory: string, path: string): Promise<Uint8Array | null> {
  assertPublishedPath(path);
  try {
    return await readFileNoFollow(join(directory, path));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
}

/** Relit une génération en staging ; null si elle n'y est pas (ramassée). */
export async function readStaged(directory: string): Promise<Map<string, Uint8Array> | null> {
  if (!(await exists(directory))) return null;
  const files = new Map<string, Uint8Array>();
  const pending = [''];
  while (pending.length > 0) {
    const relative = pending.pop() ?? '';
    for (const entry of await readdir(join(directory, relative), { withFileTypes: true })) {
      const path = relative === '' ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) {
        pending.push(path);
      } else if (entry.isFile()) {
        files.set(path, await readFileNoFollow(join(directory, path)));
      } else {
        throw new LockmasterError('PUBLISH_STAGING_INVALID', 'entrée inattendue en staging');
      }
    }
  }
  return files;
}

export async function removeStaged(directory: string): Promise<void> {
  await rm(directory, { recursive: true, force: true });
}
