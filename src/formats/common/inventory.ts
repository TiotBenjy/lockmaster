// Relevé de l'inventaire du contenu installé (docs/03 §2.1, docs/04 §3 `sensitive-content`, SEC-02) :
// bits setuid/setgid, périphériques, entrées modifiables par d'autres que root, capacités et attributs
// étendus, propriétaire, et entrées sous un chemin que le système exécute en root sans script mainteneur
// (sensitive-paths.ts). Les faits ne bloquent rien : ils envoient le paquet en revue. Un chemin interdit
// (absolu dans l'archive, `..`, caractère de contrôle) ou un lien dur sans cible est une erreur de format.

import type { ContentInventory, InstalledEntry } from '#domain/content-inventory.js';
import { FormatError } from './errors.js';
import { containsSensitivePaths, isDataPath, isSensitivePath, isSharedDirectory } from './sensitive-paths.js';
import { safeRelativePath } from './tar.js';

/** Entrées gardées par liste ; une seule suffit à déclencher la revue. */
export const MAX_LISTED_PATHS = 64;
/** PATH_MAX de Linux : au-delà, aucun outil n'installe le fichier. */
const MAX_PATH_BYTES = 4096;
/**
 * Mémoire gardée pour résoudre les liens (symboliques et durs) : borne celle du worker, tout en laissant
 * passer `maxInstalledFiles` (500 000) fichiers aux chemins de taille usuelle.
 */
const DEFAULT_MAX_RETAINED_BYTES = 192 * 1024 * 1024;
/** Coût estimé d'une entrée gardée en plus de son chemin (objet, clé de table). */
const ENTRY_OVERHEAD_BYTES = 256;

const CAPABILITY_XATTR = 'security.capability';
const SETUID = 0o4000;
const SETGID = 0o2000;
const STICKY = 0o1000;
const GROUP_WRITE = 0o020;
const OTHERS_WRITE = 0o002;
/** Lecture et traversée pour le propriétaire, le groupe et les autres. */
const READ_AND_TRAVERSE = 0o555;
/** Bits qu'un lien dur partage avec sa cible (même inode). */
const SHARED_BITS = SETUID | SETGID | GROUP_WRITE | OTHERS_WRITE;

/** Chemin d'une entrée installée, absolu et normalisé : `./usr/bin/x` -> `/usr/bin/x`. */
export function installedPath(archivePath: string): string {
  return `/${safeRelativePath(archivePath)}`;
}

/** Cible d'un lien symbolique résolue lexicalement (`..` ne remonte pas au-delà de la racine). */
function resolveLinkTarget(linkPath: string, target: string): string {
  const base = target.startsWith('/') ? [] : linkPath.split('/').slice(1, -1);
  for (const segment of target.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') base.pop();
    else base.push(segment);
  }
  return `/${base.join('/')}`;
}

function isWorldWritable(entry: InstalledEntry): boolean {
  if ((entry.mode & OTHERS_WRITE) === 0) return false;
  if (entry.type === 'file') return true;
  // Un dossier partagé (/tmp) porte le bit collant : personne n'y remplace le fichier d'un autre.
  return entry.type === 'directory' && (entry.mode & STICKY) === 0;
}

/** Chemin sensible, ou dossier qui en contient, modifiable par le groupe ou par tous (bit collant ou non). */
function isSensitiveWritable(entry: InstalledEntry): boolean {
  if ((entry.mode & (GROUP_WRITE | OTHERS_WRITE)) === 0) return false;
  if (entry.type === 'file') return isSensitivePath(entry.path);
  if (entry.type === 'directory') return isSensitivePath(entry.path) || containsSensitivePaths(entry.path);
  return false;
}

/** Dossier système partagé livré sans lecture ou traversée pour tous. */
function isClosedSharedDirectory(entry: InstalledEntry): boolean {
  if (entry.type !== 'directory' || !isSharedDirectory(entry.path)) return false;
  return (entry.mode & READ_AND_TRAVERSE) !== READ_AND_TRAVERSE;
}

/** Propriétaire non root, ou groupe non root qui peut écrire ; toléré dans les dossiers de données. */
function isNonRootOwned(entry: InstalledEntry): boolean {
  if (entry.type === 'symlink') return false;
  const groupCanWrite = !entry.groupIsRoot && (entry.mode & GROUP_WRITE) !== 0;
  if (entry.userIsRoot && !groupCanWrite) return false;
  const tolerated = isDataPath(entry.path) && !isSensitivePath(entry.path) && !containsSensitivePaths(entry.path);
  return !tolerated;
}

function hasOtherXattr(entry: InstalledEntry): boolean {
  return entry.xattrs.some((name) => name !== CAPABILITY_XATTR && !name.startsWith('user.'));
}

function requirePathLength(value: string): void {
  if (Buffer.byteLength(value) > MAX_PATH_BYTES) {
    throw new FormatError('FORMAT_LIMIT_EXCEEDED', `chemin installé de plus de ${MAX_PATH_BYTES} octets`);
  }
}

/** Ce qu'un lien dur partage avec sa cible (même inode). */
interface HardlinkTarget {
  readonly mode: number;
  readonly xattrs: readonly string[];
  readonly userIsRoot: boolean;
  readonly groupIsRoot: boolean;
}

class BoundedList {
  readonly items: string[] = [];
  overflow = false;

  add(path: string): void {
    if (this.items.length < MAX_LISTED_PATHS) this.items.push(path);
    else this.overflow = true;
  }
}

export class InventoryBuilder {
  readonly #maxRetainedBytes: number;
  #retainedBytes = 0;
  #entries = 0;
  readonly #symlinks = new Set<string>();
  readonly #hardlinks: boolean;
  /**
   * Fichiers ordinaires vus, cibles possibles d'un lien dur (qui doit les suivre dans l'archive) : seuls
   * les bits et faits qu'un lien partage avec sa cible sont gardés.
   */
  readonly #files = new Map<string, HardlinkTarget>();
  readonly #setuid = new BoundedList();
  readonly #setgid = new BoundedList();
  readonly #devices = new BoundedList();
  readonly #worldWritable = new BoundedList();
  readonly #capabilities = new BoundedList();
  readonly #extendedAttributes = new BoundedList();
  readonly #sensitive = new BoundedList();
  readonly #sensitiveWritable = new BoundedList();
  readonly #nonRootOwned = new BoundedList();

  /** `hardlinks` faux (RPM, sans entrée de ce type) : aucun fichier gardé, un lien dur est refusé. */
  constructor(options: { readonly maxRetainedBytes?: number; readonly hardlinks?: boolean } = {}) {
    this.#maxRetainedBytes = options.maxRetainedBytes ?? DEFAULT_MAX_RETAINED_BYTES;
    this.#hardlinks = options.hardlinks ?? true;
  }

  add(declared: InstalledEntry): void {
    requirePathLength(declared.path);
    if (declared.linkTarget !== undefined) requirePathLength(declared.linkTarget);
    this.#entries += 1;
    const entry = declared.type === 'hardlink' ? this.#resolveHardlink(declared) : declared;
    this.#recordFacts(entry);
    if (entry.type === 'symlink') this.#retain(entry.path, () => this.#symlinks.add(entry.path));
    if (entry.type === 'file' && this.#hardlinks) {
      const shared = {
        mode: entry.mode & SHARED_BITS,
        xattrs: entry.xattrs,
        userIsRoot: entry.userIsRoot,
        groupIsRoot: entry.groupIsRoot,
      };
      this.#retain(entry.path, () => this.#files.set(entry.path, shared));
    }
  }

  /**
   * dpkg et apk appliquent le mode de l'en-tête du lien dur à l'inode qu'il partage avec sa cible : le
   * lien est relevé comme un fichier qui cumule ses bits et ceux de la cible. La cible est un fichier
   * ordinaire déjà installé par le paquet, jamais un fichier du système.
   */
  #resolveHardlink(link: InstalledEntry): InstalledEntry {
    if (!this.#hardlinks) throw new FormatError('FORMAT_INVALID', 'lien dur inattendu');
    const target = this.#files.get(installedPath(link.linkTarget ?? ''));
    if (target === undefined) throw new FormatError('FORMAT_INVALID', 'lien dur vers un fichier absent du paquet');
    return {
      path: link.path,
      type: 'file',
      mode: link.mode | target.mode,
      xattrs: [...new Set([...link.xattrs, ...target.xattrs])],
      userIsRoot: link.userIsRoot && target.userIsRoot,
      groupIsRoot: link.groupIsRoot && target.groupIsRoot,
    };
  }

  #recordFacts(entry: InstalledEntry): void {
    const isFile = entry.type === 'file';
    if (isFile && (entry.mode & SETUID) !== 0) this.#setuid.add(entry.path);
    if (isFile && (entry.mode & SETGID) !== 0) this.#setgid.add(entry.path);
    if (entry.type === 'character-device' || entry.type === 'block-device') this.#devices.add(entry.path);
    if (isWorldWritable(entry)) this.#worldWritable.add(entry.path);
    if (entry.xattrs.includes(CAPABILITY_XATTR)) this.#capabilities.add(entry.path);
    if (hasOtherXattr(entry)) this.#extendedAttributes.add(entry.path);
    if (this.#isSensitive(entry)) this.#sensitive.add(entry.path);
    if (isSensitiveWritable(entry)) this.#sensitiveWritable.add(entry.path);
    if (isNonRootOwned(entry)) this.#nonRootOwned.add(entry.path);
  }

  #retain(path: string, store: () => void): void {
    this.#retainedBytes += ENTRY_OVERHEAD_BYTES + path.length;
    if (this.#retainedBytes > this.#maxRetainedBytes) {
      throw new FormatError('FORMAT_LIMIT_EXCEEDED', 'inventaire : trop de chemins à garder en mémoire');
    }
    store();
  }

  /**
   * Sensible : sous un chemin listé (un dossier vide n'exécute rien), dossier partagé fermé aux autres
   * comptes, lien symbolique vers un chemin listé, ou entrée placée sous un lien symbolique du même paquet (l'installation suivrait le lien).
   */
  #isSensitive(entry: InstalledEntry): boolean {
    const isDirectory = entry.type === 'directory';
    if (!isDirectory && isSensitivePath(entry.path)) return true;
    if (isClosedSharedDirectory(entry)) return true;
    const linksToSensitive =
      entry.type === 'symlink' &&
      entry.linkTarget !== undefined &&
      isSensitivePath(resolveLinkTarget(entry.path, entry.linkTarget));
    if (linksToSensitive) return true;
    return this.#underSymlink(entry.path);
  }

  #underSymlink(path: string): boolean {
    for (let slash = path.indexOf('/', 1); slash > 0; slash = path.indexOf('/', slash + 1)) {
      if (this.#symlinks.has(path.slice(0, slash))) return true;
    }
    return false;
  }

  build(): ContentInventory {
    const lists = [
      this.#setuid,
      this.#setgid,
      this.#devices,
      this.#worldWritable,
      this.#capabilities,
      this.#extendedAttributes,
      this.#sensitive,
      this.#sensitiveWritable,
      this.#nonRootOwned,
    ];
    return {
      entries: this.#entries,
      setuid: [...this.#setuid.items],
      setgid: [...this.#setgid.items],
      devices: [...this.#devices.items],
      worldWritable: [...this.#worldWritable.items],
      capabilities: [...this.#capabilities.items],
      extendedAttributes: [...this.#extendedAttributes.items],
      sensitivePaths: [...this.#sensitive.items],
      sensitiveWritable: [...this.#sensitiveWritable.items],
      nonRootOwned: [...this.#nonRootOwned.items],
      truncated: lists.some((list) => list.overflow),
    };
  }
}
