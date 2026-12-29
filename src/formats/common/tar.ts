// Lecteur tar en lecture seule et borné (ADR-0015) pour les petites archives déjà décompressées
// (control.tar des .deb, membre de contrôle des .apk). Les en-têtes sont lus par tar-header.ts ; aucun
// fichier n'est créé : les entrées sont rendues en mémoire.

import { FormatError, throwIfAborted } from './errors.js';
import {
  applyExtended,
  BLOCK,
  hasControlCharacter,
  isExtended,
  isZeroBlock,
  NO_PENDING,
  readHeader,
  resolveHeader,
  tarInvalid,
} from './tar-header.js';
import type { TarEntryType } from './tar-header.types.js';

export type { TarEntryType } from './tar-header.types.js';

export interface TarEntry {
  /** Chemin tel qu'écrit dans l'archive (UTF-8 valide) ; `safeRelativePath` le normalise. */
  readonly path: string;
  readonly type: TarEntryType;
  readonly mode: number;
  readonly size: number;
  readonly linkTarget?: string;
  /** Contenu (vide pour tout ce qui n'est pas un fichier ordinaire). */
  readonly data: Uint8Array;
}

export interface TarOptions {
  readonly maxEntries: number;
  /** Taille maximale du contenu d'une entrée. */
  readonly maxEntryBytes: number;
  /** Taille maximale d'un en-tête étendu (pax, nom long GNU). */
  readonly maxExtendedHeaderBytes: number;
  /** Exige les deux blocs nuls de fin (faux pour le contrôle apk, écrit sans eux). */
  readonly requireEndMarker: boolean;
  readonly signal?: AbortSignal | undefined;
}

export function parseTar(bytes: Uint8Array, options: TarOptions): TarEntry[] {
  const entries: TarEntry[] = [];
  const extendedOptions = { maxExtendedHeaderBytes: options.maxExtendedHeaderBytes, pax: 'control' as const };
  let pending = NO_PENDING;
  let offset = 0;
  for (;;) {
    throwIfAborted(options.signal);
    if (offset === bytes.length && !options.requireEndMarker && pending.kinds.size === 0) return entries;
    const header = block(bytes, offset);
    if (isZeroBlock(header)) {
      if (pending.kinds.size > 0) throw tarInvalid(offset, 'en-tête étendu sans entrée');
      checkEnd(bytes, offset, options.requireEndMarker);
      return entries;
    }
    const raw = readHeader(header, offset);
    const dataEnd = offset + BLOCK + raw.size;
    if (dataEnd > bytes.length) throw new FormatError('FORMAT_TRUNCATED', `tar : données tronquées à ${offset}`);
    const data = bytes.subarray(offset + BLOCK, dataEnd);
    offset = offset + BLOCK + Math.ceil(raw.size / BLOCK) * BLOCK;
    if (isExtended(raw.typeflag)) {
      pending = applyExtended(pending, raw.typeflag, data, extendedOptions, offset);
      continue;
    }
    if (entries.length >= options.maxEntries) {
      throw new FormatError('FORMAT_LIMIT_EXCEEDED', `tar : plus de ${options.maxEntries} entrées`);
    }
    entries.push(buildEntry(resolveHeader(raw, pending), data, options));
    pending = NO_PENDING;
  }
}

function buildEntry(resolved: ReturnType<typeof resolveHeader>, data: Uint8Array, options: TarOptions): TarEntry {
  const { path, type, mode, linkTarget } = resolved;
  if (type !== 'file') {
    const empty = new Uint8Array(0);
    if (linkTarget !== undefined) return { path, type, mode, size: 0, linkTarget, data: empty };
    return { path, type, mode, size: 0, data: empty };
  }
  if (data.length > options.maxEntryBytes) {
    throw new FormatError('FORMAT_LIMIT_EXCEEDED', `tar : entrée de plus de ${options.maxEntryBytes} octets`);
  }
  return { path, type, mode, size: data.length, data: data.slice() };
}

/** Après le premier bloc nul : rien d'autre que des zéros (pas d'entrée cachée derrière la fin). */
function checkEnd(bytes: Uint8Array, offset: number, requireEndMarker: boolean): void {
  if (requireEndMarker) block(bytes, offset + BLOCK);
  for (let index = offset; index < bytes.length; index += 1) {
    if (bytes[index] !== 0) throw tarInvalid(offset, "données après la fin de l'archive");
  }
}

function block(bytes: Uint8Array, offset: number): Uint8Array {
  if (offset + BLOCK > bytes.length) throw new FormatError('FORMAT_TRUNCATED', `tar : bloc tronqué à ${offset}`);
  return bytes.subarray(offset, offset + BLOCK);
}

/**
 * Chemin relatif sûr : retire les `./` et les `/` redondants, refuse chemin absolu, `..`,
 * barre oblique inverse et caractères de contrôle. Rend '' pour la racine de l'archive.
 */
export function safeRelativePath(path: string): string {
  if (path.startsWith('/') || path.includes('\\') || hasControlCharacter(path) || BIDI_CONTROLS.test(path)) {
    throw tarInvalid(-1, 'chemin interdit');
  }
  const segments = path.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (segments.includes('..')) throw tarInvalid(-1, 'chemin interdit');
  return segments.join('/');
}

/** Marques de direction (U+200E, U+200F, U+202A à U+202E, U+2066 à U+2069) : un nom affiché trompeur. */
const BIDI_CONTROLS = /[\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
