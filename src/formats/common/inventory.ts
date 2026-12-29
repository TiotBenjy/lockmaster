// Relevé de l'inventaire du contenu installé (docs/03 §2.1, docs/04 §3 `sensitive-content`, SEC-02) :
// bits setuid/setgid, périphériques, fichiers et dossiers modifiables par tous, capacités, et entrées sous
// un chemin que le système exécute en root sans script mainteneur. Les faits ne bloquent rien : ils
// envoient le paquet en revue. Un chemin interdit (absolu dans l'archive, `..`, caractère de contrôle)
// est une erreur de format.

import type { ContentInventory, InstalledEntry } from '#domain/content-inventory.js';
import { safeRelativePath } from './tar.js';

/** Entrées gardées par liste ; une seule suffit à déclencher la revue. */
export const MAX_LISTED_PATHS = 64;

/**
 * Chemins exécutés ou lus en root sans script mainteneur, ou qui changent la confiance du gestionnaire
 * de paquets. Liste de docs/03 §2.1 (cron, apt.conf.d, sudoers.d, ld.so.preload, udev, systemd,
 * profile.d), étendue aux équivalents usuels : la mise en revue est le seul effet, un faux positif ne
 * coûte qu'une décision humaine. Un préfixe sans `/` final couvre aussi les noms qui le prolongent
 * (`/etc/cron` couvre `/etc/cron.d/` et `/etc/crontab`).
 */
const SENSITIVE_PREFIXES: readonly string[] = [
  '/etc/cron',
  '/etc/anacrontab',
  '/var/spool/cron/',
  '/etc/apt/',
  '/etc/dpkg/',
  '/etc/yum.repos.d/',
  '/etc/yum/',
  '/etc/dnf/',
  '/etc/rpm/',
  '/etc/pki/rpm-gpg/',
  '/etc/apk/',
  '/usr/share/keyrings/',
  '/etc/sudoers',
  '/etc/ld.so.preload',
  '/etc/ld.so.conf',
  '/etc/udev/',
  '/lib/udev/',
  '/usr/lib/udev/',
  '/etc/systemd/',
  '/lib/systemd/',
  '/usr/lib/systemd/',
  '/etc/init.d/',
  '/etc/rc',
  '/etc/profile',
  '/etc/bash.bashrc',
  '/etc/environment',
  '/etc/pam.d/',
  '/etc/security/',
  '/etc/ssh/',
  '/root/',
  '/etc/modprobe.d/',
  '/etc/modules-load.d/',
  '/lib/modprobe.d/',
  '/usr/lib/modprobe.d/',
  '/etc/polkit-1/',
  '/usr/share/polkit-1/',
  '/etc/xdg/autostart/',
  '/etc/X11/Xsession.d/',
  '/etc/NetworkManager/dispatcher.d/',
];

export function isSensitivePath(path: string): boolean {
  return SENSITIVE_PREFIXES.some((prefix) => path === prefix.replace(/\/$/, '') || path.startsWith(prefix));
}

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

const SETUID = 0o4000;
const SETGID = 0o2000;
const STICKY = 0o1000;
const OTHERS_WRITE = 0o002;

function isWorldWritable(entry: InstalledEntry): boolean {
  if ((entry.mode & OTHERS_WRITE) === 0) return false;
  if (entry.type === 'file') return true;
  // Un dossier partagé (/tmp) porte le bit collant : personne n'y remplace le fichier d'un autre.
  return entry.type === 'directory' && (entry.mode & STICKY) === 0;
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
  #entries = 0;
  readonly #symlinks = new Set<string>();
  readonly #setuid = new BoundedList();
  readonly #setgid = new BoundedList();
  readonly #devices = new BoundedList();
  readonly #worldWritable = new BoundedList();
  readonly #capabilities = new BoundedList();
  readonly #sensitive = new BoundedList();

  add(entry: InstalledEntry): void {
    this.#entries += 1;
    const isFile = entry.type === 'file';
    if (isFile && (entry.mode & SETUID) !== 0) this.#setuid.add(entry.path);
    if (isFile && (entry.mode & SETGID) !== 0) this.#setgid.add(entry.path);
    if (entry.type === 'character-device' || entry.type === 'block-device') this.#devices.add(entry.path);
    if (isWorldWritable(entry)) this.#worldWritable.add(entry.path);
    if (entry.capabilities) this.#capabilities.add(entry.path);
    if (this.#isSensitive(entry)) this.#sensitive.add(entry.path);
    if (entry.type === 'symlink') this.#symlinks.add(entry.path);
  }

  /**
   * Sensible : sous un chemin listé (un dossier vide n'exécute rien), lien symbolique vers un tel chemin,
   * ou entrée placée sous un lien symbolique du même paquet (l'installation suivrait le lien).
   */
  #isSensitive(entry: InstalledEntry): boolean {
    const isDirectory = entry.type === 'directory';
    if (!isDirectory && isSensitivePath(entry.path)) return true;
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
    const lists = [this.#setuid, this.#setgid, this.#devices, this.#worldWritable, this.#capabilities, this.#sensitive];
    return {
      entries: this.#entries,
      setuid: [...this.#setuid.items],
      setgid: [...this.#setgid.items],
      devices: [...this.#devices.items],
      worldWritable: [...this.#worldWritable.items],
      capabilities: [...this.#capabilities.items],
      sensitivePaths: [...this.#sensitive.items],
      truncated: lists.some((list) => list.overflow),
    };
  }
}
