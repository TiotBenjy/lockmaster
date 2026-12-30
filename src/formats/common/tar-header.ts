// En-têtes tar communs au lecteur en mémoire (tar.ts, archives de contrôle) et au lecteur en flux
// (tar-stream.ts, fichiers installés) : ustar POSIX.1-1988, pax POSIX.1-2001 (`x`, `g`), extensions GNU
// (`L`, `K`, tailles en base 256). Référence : POSIX `pax` (IEEE Std 1003.1-2017, ustar Interchange
// Format et pax Header Block), GNU tar manual « Basic Tar Format ».

import { at } from './bytes.js';
import { FormatError } from './errors.js';
import type {
  ExtendedOptions,
  PaxPolicy,
  RawTarHeader,
  ResolvedTarHeader,
  TarEntryType,
  TarOwner,
  TarPending,
} from './tar-header.types.js';

export const BLOCK = 512;

const TYPES: Readonly<Record<string, TarEntryType>> = {
  '0': 'file',
  '\0': 'file',
  '7': 'file',
  '1': 'hardlink',
  '2': 'symlink',
  '3': 'character-device',
  '4': 'block-device',
  '5': 'directory',
  '6': 'fifo',
};
const EXTENDED = new Set(['x', 'g', 'L', 'K']);
/**
 * Clés pax admises : celles qui changent nom, cible ou taille sont contrôlées (`reconcile`), les autres
 * sont des métadonnées sans effet sur le contenu. Toute autre clé (GNU.sparse.*, hdrcharset...) pourrait
 * changer ce qu'un autre lecteur extrait : refusée.
 */
const PAX_CONTROLLED_KEYS = new Set(['path', 'linkpath', 'size']);
const PAX_METADATA_KEYS = new Set(['mtime', 'atime', 'ctime', 'uid', 'gid', 'uname', 'gname', 'comment']);
/**
 * Fichiers installés seulement : attributs étendus (GNU tar et bsdtar, dont les capacités
 * `security.capability`) et empreinte écrite par abuild-tar `--hash` (APK). Leur nom est relevé, leur
 * valeur jamais interprétée.
 */
const XATTR_PREFIXES = ['SCHILY.xattr.', 'LIBARCHIVE.xattr.'];
const APK_CHECKSUM = /^APK-TOOLS\.checksum\.[A-Z0-9]+$/;
const utf8 = new TextDecoder('utf-8', { fatal: true });

export const NO_PENDING: TarPending = { kinds: new Set(), xattrs: [], owner: {} };

export function isExtended(typeflag: string): boolean {
  return EXTENDED.has(typeflag);
}

export function isZeroBlock(header: Uint8Array): boolean {
  return header.every((byte) => byte === 0);
}

export function readHeader(header: Uint8Array, offset: number): RawTarHeader {
  const magic = latin1(header.subarray(257, 265));
  const posix = magic === 'ustar\u000000';
  if (!posix && magic !== 'ustar  \0') throw tarInvalid(offset, 'magie ustar absente');
  if (!checksumMatches(header)) throw tarInvalid(offset, 'somme de contrôle fausse');
  // apk-tools prend un nom qui commence par NUL pour un bloc de fin et lit le bloc suivant sans sauter
  // les données (src/io_archive.c) : un en-tête caché dans ces données serait installé sans être vu ici.
  if (header[0] === 0) throw tarInvalid(offset, 'nom vide');
  const name = fieldText(header.subarray(0, 100), offset);
  // Sous la magie GNU, la zone 345-500 n'est pas un préfixe pour GNU tar, mais apk-tools l'y lit quand
  // elle n'est pas vide (src/io_archive.c) : elle doit être nulle pour que tous lisent le même nom.
  if (!posix && header[345] !== 0) throw tarInvalid(offset, 'zone de préfixe non nulle sous la magie GNU');
  const prefix = posix ? fieldText(header.subarray(345, 500), offset) : '';
  return {
    path: prefix === '' ? name : `${prefix}/${name}`,
    linkTarget: fieldText(header.subarray(157, 257), offset),
    pathFieldFull: !header.subarray(0, 100).includes(0),
    linkFieldFull: !header.subarray(157, 257).includes(0),
    typeflag: String.fromCharCode(at(header, 156)),
    mode: octalNumber(header.subarray(100, 108), offset) & 0o7777,
    size: sizeField(header.subarray(124, 136), offset),
    owner: {
      uid: octalNumber(header.subarray(108, 116), offset),
      gid: octalNumber(header.subarray(116, 124), offset),
      uname: fieldText(header.subarray(265, 297), offset),
      gname: fieldText(header.subarray(297, 329), offset),
    },
  };
}

/** Nom root ou absent, identifiant 0 ou absent : `root` au sens de dpkg et d'apk, qui préfèrent le nom. */
function isRootIdentity(name: string | undefined, id: number | undefined): boolean {
  const nameIsRoot = name === undefined || name === '' || name === 'root';
  const idIsRoot = id === undefined || id === 0;
  return nameIsRoot && idIsRoot;
}

function ownerIsRoot(ustar: TarOwner, pax: TarOwner): { userIsRoot: boolean; groupIsRoot: boolean } {
  return {
    userIsRoot: isRootIdentity(ustar.uname, ustar.uid) && isRootIdentity(pax.uname, pax.uid),
    groupIsRoot: isRootIdentity(ustar.gname, ustar.gid) && isRootIdentity(pax.gname, pax.gid),
  };
}

/** Type, chemin et cible d'une entrée, une fois ses en-têtes étendus appliqués et contrôlés. */
export function resolveHeader(raw: RawTarHeader, pending: TarPending): ResolvedTarHeader {
  const type = TYPES[raw.typeflag];
  if (type === undefined) throw tarInvalid(-1, "type d'entrée non pris en charge");
  if (pending.size !== undefined && pending.size !== raw.size) throw tarInvalid(-1, 'taille pax différente de ustar');
  const path = reconcile(pending.path, raw.path, raw.pathFieldFull);
  if (path === '') throw tarInvalid(-1, 'chemin vide');
  if (type !== 'file' && raw.size > 0) throw tarInvalid(-1, "données sur une entrée qui n'en a pas");
  const resolved = {
    path,
    type,
    mode: raw.mode,
    size: raw.size,
    xattrs: pending.xattrs,
    ...ownerIsRoot(raw.owner, pending.owner),
  };
  if (type === 'symlink' || type === 'hardlink') {
    return { ...resolved, linkTarget: reconcile(pending.linkTarget, raw.linkTarget, raw.linkFieldFull) };
  }
  return resolved;
}

/**
 * Chemin étendu (pax, GNU) et chemin ustar doivent concorder : égaux, ou le champ ustar plein en
 * est le début (troncature écrite par GNU tar). Sinon un lecteur qui ignore l'extension verrait un
 * autre nom (par exemple `./postinst`) que celui retenu ici.
 */
function reconcile(extended: string | undefined, ustar: string, fieldFull: boolean): string {
  if (extended === undefined || extended === ustar) return ustar;
  if (fieldFull && isCanonical(ustar) && extended.startsWith(ustar)) return extended;
  throw tarInvalid(-1, 'chemin étendu différent du nom ustar');
}

/**
 * Nom tronqué sans segment vide ni `.` (hors `./` initial) : sa forme normalisée garde presque tous
 * ses caractères, donc un lecteur qui ignore l'extension ne peut pas y lire un nom court.
 */
function isCanonical(path: string): boolean {
  const body = path.startsWith('./') ? path.slice(2) : path;
  const segments = body.split('/');
  return segments.every(
    (segment, index) => segment !== '.' && segment !== '..' && (segment !== '' || index === segments.length - 1),
  );
}

export function applyExtended(
  pending: TarPending,
  typeflag: string,
  data: Uint8Array,
  options: ExtendedOptions,
  offset: number,
): TarPending {
  if (data.length > options.maxExtendedHeaderBytes) {
    throw new FormatError(
      'FORMAT_LIMIT_EXCEEDED',
      `tar : en-tête étendu de plus de ${options.maxExtendedHeaderBytes} octets`,
    );
  }
  if (typeflag === 'g') {
    const global = parsePax(data, offset, 'control');
    // Un propriétaire global vaudrait pour toutes les entrées suivantes (POSIX) : refusé comme le chemin.
    const hasValues =
      global.path !== undefined ||
      global.linkTarget !== undefined ||
      global.size !== undefined ||
      Object.keys(global.owner).length > 0;
    if (pending.kinds.size > 0 || hasValues) throw tarInvalid(offset, 'en-tête pax global inattendu');
    return pending;
  }
  if (pending.kinds.has(typeflag)) throw tarInvalid(offset, 'en-tête étendu répété');
  const kinds = new Set([...pending.kinds, typeflag]);
  const values = extendedValues(typeflag, data, options.pax, offset);
  if (
    (values.path !== undefined && pending.path !== undefined) ||
    (values.linkTarget !== undefined && pending.linkTarget !== undefined)
  ) {
    throw tarInvalid(offset, 'deux en-têtes étendus pour le même chemin');
  }
  return {
    ...pending,
    ...values,
    xattrs: [...pending.xattrs, ...values.xattrs],
    owner: { ...pending.owner, ...values.owner },
    kinds,
  };
}

interface PaxValues {
  path?: string;
  linkTarget?: string;
  size?: number;
  xattrs: string[];
  owner: { uid?: number; gid?: number; uname?: string; gname?: string };
}

function extendedValues(typeflag: string, data: Uint8Array, pax: PaxPolicy, offset: number): PaxValues {
  if (typeflag === 'L') return { path: fieldText(data, offset), xattrs: [], owner: {} };
  if (typeflag === 'K') return { linkTarget: fieldText(data, offset), xattrs: [], owner: {} };
  return parsePax(data, offset, pax);
}

/** Nom de l'attribut étendu porté par une clé pax, ou undefined si la clé n'en est pas un. */
function xattrName(key: string): string | undefined {
  const prefix = XATTR_PREFIXES.find((candidate) => key.startsWith(candidate));
  if (prefix === undefined) return undefined;
  return key.slice(prefix.length);
}

/** Enregistrements pax `"<longueur> <clé>=<valeur>\n"` ; seules path, linkpath et size servent. */
function parsePax(data: Uint8Array, offset: number, policy: PaxPolicy): PaxValues {
  const result: PaxValues = { xattrs: [], owner: {} };
  let position = 0;
  while (position < data.length) {
    const space = data.indexOf(0x20, position);
    const length = space > position ? decimal(latin1(data.subarray(position, space))) : Number.NaN;
    const end = position + length;
    if (!Number.isSafeInteger(length) || end > data.length || data[end - 1] !== 0x0a) {
      throw tarInvalid(offset, 'enregistrement pax mal formé');
    }
    const { key, value } = paxRecord(data.subarray(space + 1, end - 1), offset, policy);
    if (key === 'path') result.path = value;
    else if (key === 'linkpath') result.linkTarget = value;
    else if (key === 'size') result.size = decimalOrThrow(value, offset);
    else if (key === 'uid') result.owner.uid = decimalOrThrow(value, offset);
    else if (key === 'gid') result.owner.gid = decimalOrThrow(value, offset);
    else if (key === 'uname') result.owner.uname = value;
    else if (key === 'gname') result.owner.gname = value;
    else {
      const xattr = xattrName(key);
      if (xattr !== undefined) result.xattrs.push(xattr);
    }
    position = end;
  }
  return result;
}

function paxRecord(bytes: Uint8Array, offset: number, policy: PaxPolicy): { key: string; value: string } {
  const equals = bytes.indexOf(0x3d);
  if (equals <= 0) throw tarInvalid(offset, 'enregistrement pax sans clé');
  const key = textOf(bytes.subarray(0, equals), offset);
  if (!keyAllowed(key, policy)) throw tarInvalid(offset, 'clé pax non admise');
  // La valeur d'un attribut étendu est binaire (capacités) : jamais décodée ni interprétée.
  if (xattrName(key) !== undefined) return { key, value: '' };
  return { key, value: textOf(bytes.subarray(equals + 1), offset) };
}

function keyAllowed(key: string, policy: PaxPolicy): boolean {
  if (PAX_CONTROLLED_KEYS.has(key) || PAX_METADATA_KEYS.has(key)) return true;
  if (policy !== 'installed') return false;
  const xattr = xattrName(key);
  if (xattr !== undefined) return xattr !== '' && !hasControlCharacter(xattr);
  return APK_CHECKSUM.test(key);
}

function checksumMatches(header: Uint8Array): boolean {
  let unsigned = 0;
  let signed = 0;
  for (let index = 0; index < BLOCK; index += 1) {
    const byte = index >= 148 && index < 156 ? 0x20 : at(header, index);
    unsigned += byte;
    signed += byte > 0x7f ? byte - 0x100 : byte;
  }
  const stored = octalNumber(header.subarray(148, 156), -1);
  return stored === unsigned || stored === signed;
}

/** Taille : octal ASCII, ou base 256 (premier octet 0x80, extension GNU) pour les gros fichiers. */
function sizeField(field: Uint8Array, offset: number): number {
  if (field[0] !== 0x80) return octalNumber(field, offset);
  let value = 0;
  for (const byte of field.subarray(1)) value = value * 256 + byte;
  if (!Number.isSafeInteger(value)) throw tarInvalid(offset, 'taille hors limites');
  return value;
}

function octalNumber(field: Uint8Array, offset: number): number {
  const digits = latin1(field)
    .replace(/[\0 ]+$/, '')
    .replace(/^ +/, '');
  if (!/^[0-7]{1,12}$/.test(digits)) throw tarInvalid(offset, 'champ numérique non octal');
  return Number.parseInt(digits, 8);
}

function decimal(value: string): number {
  return /^\d{1,15}$/.test(value) ? Number.parseInt(value, 10) : Number.NaN;
}

function decimalOrThrow(value: string, offset: number): number {
  const parsed = decimal(value);
  if (Number.isNaN(parsed)) throw tarInvalid(offset, 'nombre pax non décimal');
  return parsed;
}

/** Champ d'en-tête : texte UTF-8 strict coupé au premier octet nul. */
export function fieldText(field: Uint8Array, offset: number): string {
  const nul = field.indexOf(0);
  return textOf(nul >= 0 ? field.subarray(0, nul) : field, offset);
}

/** Texte d'un enregistrement pax : UTF-8 strict, sans octet nul. */
function textOf(content: Uint8Array, offset: number): string {
  if (content.includes(0)) throw tarInvalid(offset, 'octet nul dans un enregistrement pax');
  try {
    return utf8.decode(content);
  } catch {
    throw tarInvalid(offset, 'texte UTF-8 invalide');
  }
}

function latin1(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
}

export function tarInvalid(offset: number, reason: string): FormatError {
  return new FormatError('FORMAT_INVALID', offset >= 0 ? `tar : ${reason} (à ${offset})` : `tar : ${reason}`);
}

/** Contrôles C0, DEL et C1 (docs/02 §3.2). */
export function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}
