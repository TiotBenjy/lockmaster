import { createHash } from 'node:crypto';
import { LockmasterError } from '#domain/errors.js';
import type {
  InventoryEntry,
  PackageFile,
  PrepareOptions,
  PublishTarget,
  PutPackageOutcome,
} from '#publish/targets/types.js';
import { assertPublishedPath, resolvePublishedLink } from '#storage/paths.js';

// Cible de publication en mémoire : mêmes règles que la cible locale (contrat PublishTarget), pour les
// tests du publieur. `failNext` simule une panne de la cible à l'opération suivante.

type Node = { kind: 'file'; data: Uint8Array } | { kind: 'link'; target: string } | { kind: 'directory' };

export class MemoryTarget implements PublishTarget {
  readonly name: string;
  readonly public = new Map<string, Node>();
  readonly private = new Map<string, Uint8Array>();
  state: Uint8Array | null = null;
  /** public/ et private/ existent : créées par le premier `prepare`. */
  #hasZones = false;
  /** Dérive simulée : un lien a pris la place du fichier d'état, ou a été posé dans private/. */
  readonly linked = new Set<'state' | 'private'>();
  /** Nom de l'opération qui échouera à son prochain appel (TARGET_UNAVAILABLE). */
  failNext: keyof PublishTarget | null = null;
  /** Lien dont la bascule échoue tant qu'il est posé ici : bascule partielle d'une génération. */
  brokenLink: string | null = null;
  readonly calls: string[] = [];
  /** Attendu avant chaque suppression : permet d'entrelacer deux publications (tests de concurrence). */
  beforeRemove: ((paths: readonly string[]) => Promise<void>) | null = null;
  /** Attendu avant l'écriture de la zone privée (tests de concurrence). */
  beforeWritePrivate: (() => Promise<void>) | null = null;

  constructor(name = 'memory') {
    this.name = name;
  }

  #enter(operation: keyof PublishTarget): void {
    this.calls.push(operation);
    this.#failIfRequested(operation);
  }

  /** Lectures : panne simulable, sans entrer dans `calls` (réservé aux opérations qui écrivent). */
  #failIfRequested(operation: keyof PublishTarget): void {
    if (this.failNext === operation) {
      this.failNext = null;
      throw new LockmasterError('TARGET_UNAVAILABLE', `cible ${this.name} : panne simulée (${operation})`);
    }
  }

  #refuseLinked(zone: 'state' | 'private'): void {
    if (this.linked.has(zone)) throw new LockmasterError('TARGET_DRIFT', `lien inattendu : ${zone}`);
  }

  #mkdirs(path: string): void {
    const segments = path.split('/');
    for (let i = 1; i < segments.length; i++) {
      const dir = segments.slice(0, i).join('/');
      const node = this.public.get(dir);
      if (node !== undefined && node.kind !== 'directory')
        throw new LockmasterError('TARGET_DRIFT', `${dir} n'est pas un dossier`);
      this.public.set(dir, { kind: 'directory' });
    }
  }

  /** Suit les liens des segments intermédiaires et finaux (sous public/). */
  #resolve(path: string, depth = 0): string {
    if (depth > 8) throw new LockmasterError('TARGET_DRIFT', 'trop de liens');
    const segments = path.split('/');
    for (let i = 1; i <= segments.length; i++) {
      const prefix = segments.slice(0, i).join('/');
      const node = this.public.get(prefix);
      if (node?.kind === 'link') {
        const rest = segments.slice(i).join('/');
        const resolved = resolvePublishedLink(prefix, node.target);
        return this.#resolve(rest === '' ? resolved : `${resolved}/${rest}`, depth + 1);
      }
    }
    return path;
  }

  async prepare(options: PrepareOptions = {}): Promise<void> {
    this.#enter('prepare');
    if (options.zonesMustExist === true && !this.#hasZones) {
      throw new LockmasterError('TARGET_ZONE_MISSING', `cible ${this.name} : zones absentes`);
    }
    this.#hasZones = true;
  }

  async putPackage(file: PackageFile): Promise<PutPackageOutcome> {
    assertPublishedPath(file.path);
    this.#enter('putPackage');
    const parts: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of file.open()) {
      size += chunk.length;
      // Même règle que la cible locale : coupé dès que la taille annoncée est dépassée (SEC-25).
      if (size > file.size)
        throw new LockmasterError('TARGET_CONTENT_MISMATCH', 'flux plus long que la taille annoncée');
      parts.push(chunk);
    }
    const data = new Uint8Array(Buffer.concat(parts));
    const digest = createHash('sha256').update(data).digest('hex');
    if (digest !== file.sha256 || data.length !== file.size) {
      throw new LockmasterError('TARGET_CONTENT_MISMATCH', 'contenu différent de celui annoncé');
    }
    const existing = this.public.get(file.path);
    if (existing !== undefined) {
      if (existing.kind === 'file' && createHash('sha256').update(existing.data).digest('hex') === file.sha256) {
        return 'present';
      }
      throw new LockmasterError('TARGET_FILE_CONFLICT', `fichier de paquet différent déjà présent : ${file.path}`);
    }
    this.#mkdirs(file.path);
    this.public.set(file.path, { kind: 'file', data });
    return 'written';
  }

  async putGeneration(directory: string, files: ReadonlyMap<string, Uint8Array>): Promise<void> {
    assertPublishedPath(directory);
    for (const path of files.keys()) assertPublishedPath(`${directory}/${path}`);
    this.#enter('putGeneration');
    if (this.public.has(directory))
      throw new LockmasterError('TARGET_GENERATION_EXISTS', `génération déjà présente : ${directory}`);
    this.#mkdirs(`${directory}/x`);
    for (const [path, data] of files) {
      this.#mkdirs(`${directory}/${path}`);
      this.public.set(`${directory}/${path}`, { kind: 'file', data: new Uint8Array(data) });
    }
  }

  async switchLink(link: string, target: string): Promise<void> {
    const resolved = resolvePublishedLink(link, target);
    this.#enter('switchLink');
    if (this.brokenLink === link) {
      throw new LockmasterError('TARGET_UNAVAILABLE', `cible ${this.name} : panne simulée (${link})`);
    }
    const pointed = this.public.get(resolved);
    if (pointed === undefined) throw new LockmasterError('TARGET_LINK_TARGET_MISSING', `cible absente : ${resolved}`);
    if (pointed.kind === 'link') throw new LockmasterError('TARGET_DRIFT', `${resolved} est un lien`);
    const existing = this.public.get(link);
    if (existing !== undefined && existing.kind !== 'link')
      throw new LockmasterError('TARGET_DRIFT', `${link} n'est pas un lien`);
    this.#mkdirs(link);
    this.public.set(link, { kind: 'link', target });
  }

  async writePublic(path: string, data: Uint8Array): Promise<void> {
    assertPublishedPath(path);
    if (!path.startsWith('keys/')) throw new LockmasterError('TARGET_PATH_REFUSED', `hors de keys/ : ${path}`);
    this.#enter('writePublic');
    const existing = this.public.get(path);
    if (existing !== undefined && existing.kind !== 'file')
      throw new LockmasterError('TARGET_DRIFT', `${path} n'est pas un fichier`);
    this.#mkdirs(path);
    this.public.set(path, { kind: 'file', data: new Uint8Array(data) });
  }

  async readLink(link: string): Promise<string | null> {
    assertPublishedPath(link);
    const node = this.public.get(link);
    if (node === undefined) return null;
    if (node.kind !== 'link') throw new LockmasterError('TARGET_DRIFT', `${link} n'est pas un lien`);
    return node.target;
  }

  async readPublic(path: string): Promise<Uint8Array | null> {
    assertPublishedPath(path);
    const node = this.public.get(this.#resolve(path));
    return node?.kind === 'file' ? node.data : null;
  }

  async writePrivate(files: ReadonlyMap<string, Uint8Array>): Promise<void> {
    for (const path of files.keys()) assertPublishedPath(path);
    this.#enter('writePrivate');
    if (this.beforeWritePrivate !== null) await this.beforeWritePrivate();
    this.private.clear();
    this.linked.delete('private');
    for (const [path, data] of files) this.private.set(path, new Uint8Array(data));
  }

  async readPrivate(): Promise<Map<string, Uint8Array>> {
    this.#refuseLinked('private');
    return new Map(this.private);
  }

  async writeState(state: Uint8Array): Promise<void> {
    this.#enter('writeState');
    this.linked.delete('state');
    this.state = new Uint8Array(state);
  }

  async readState(): Promise<Uint8Array | null> {
    this.#failIfRequested('readState');
    this.#refuseLinked('state');
    return this.state;
  }

  async remove(paths: readonly string[]): Promise<void> {
    for (const path of paths) assertPublishedPath(path);
    this.#enter('remove');
    if (this.beforeRemove !== null) await this.beforeRemove(paths);
    for (const path of paths) {
      for (const key of [...this.public.keys()]) {
        if (key === path || key.startsWith(`${path}/`)) this.public.delete(key);
      }
    }
  }

  async inventory(prefix: string): Promise<InventoryEntry[]> {
    assertPublishedPath(prefix);
    return [...this.public.entries()]
      .filter(([path]) => path.startsWith(`${prefix}/`))
      .map(([path, node]) =>
        node.kind === 'link' ? { path, kind: 'link' as const, linkTarget: node.target } : { path, kind: node.kind },
      )
      .sort((a, b) => (a.path < b.path ? -1 : 1));
  }
}
