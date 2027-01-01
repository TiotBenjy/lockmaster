// `replaces` d'un paquet sans dossier (docs/03 §4.3). apk écrit sa base des paquets installés par un tampon de
// 5120 octets, qu'il ne vide qu'au premier dossier (`F:`) d'un paquet : ceux qui n'en ont pas y laissent leurs
// lignes, qui s'additionnent d'un paquet à l'autre jusqu'à tronquer la base. Alpine publie de tels paquets (51 des
// 4963 paquets à `replaces` de 3.20 et 3.22 que apk extrait, 44 octets au plus) : ils sont admis, avec une borne
// plus basse que la borne générale d'index-builder.ts.

import { FormatError } from '../common/errors.js';
import type { ResolvedTarHeader } from '../common/tar-header.types.js';

const MAX_REPLACES_BYTES = 64;

/**
 * Vrai si apk écrit une ligne `F:` pour cette entrée. Il ignore un nom qui commence par un point (`./usr/`
 * compris) ou qui contient `/./`, et ne crée pas le dossier d'un fichier sans entrée de dossier (mesuré sur 2.14.4
 * et 2.14.12). Un fichier à la racine écrit aussi `F:`, sauf si son type est nul : le cas n'existe dans aucun
 * paquet officiel à `replaces`, il est compté ici comme sans dossier. Exportée : la limite de paquets sans dossier
 * par canal (docs/09 §M5) doit compter avec la même règle.
 */
export function writesDirectoryLine({ type, path }: Pick<ResolvedTarHeader, 'type' | 'path'>): boolean {
  return type === 'directory' && !path.startsWith('.') && !path.includes('/./');
}

/** Contrôle à nourrir de chaque entrée du membre de données, puis à conclure quand il est lu en entier. */
export class DirectorylessReplacesCheck {
  readonly #replacesBytes: number;
  #hasDirectoryLine = false;

  constructor(replaces: readonly string[]) {
    this.#replacesBytes = Buffer.byteLength(replaces.join(' '));
  }

  add(entry: ResolvedTarHeader): void {
    if (writesDirectoryLine(entry)) this.#hasDirectoryLine = true;
  }

  /** À lire une fois l'archive lue en entier. */
  get hasDirectoryLine(): boolean {
    return this.#hasDirectoryLine;
  }

  finish(): void {
    if (this.#hasDirectoryLine || this.#replacesBytes <= MAX_REPLACES_BYTES) return;
    const reason = `replaces de plus de ${MAX_REPLACES_BYTES} octets dans un paquet sans dossier`;
    throw new FormatError('FORMAT_LIMIT_EXCEEDED', `paquet APK : ${reason}`);
  }
}
