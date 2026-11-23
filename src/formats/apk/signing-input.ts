// Contenus présentés au signataire pour une signature RSA APK (ADR-0009, docs/03 §4.3). La signature
// porte sur les octets compressés d'un membre gzip : le membre contrôle d'un .apk (apk-package) ou le
// flux n°2 d'APKINDEX.tar.gz (apk-index). Chaque lecteur exige un seul membre gzip couvrant tout le
// contenu, puis une structure exacte, pour que le signataire sache ce que sa signature autorisera.

import { FormatError, throwIfAborted } from '../common/errors.js';
import { readGzipMember } from '../common/gzip-member.js';
import { BufferSource } from '../common/source.js';
import { parseTar, type TarEntry } from '../common/tar.js';
import { hasForbiddenCharacter } from '../common/text.js';
import type { ParseOptions } from '../package-format.js';
import { readControlFiles } from './layout.js';
import { readApkMetadata } from './metadata.js';
import { parsePkgInfo } from './pkginfo.js';

/** Taille décompressée maximale du flux n°2 d'un APKINDEX (100 000 paquets tiennent largement). */
export const MAX_APKINDEX_BYTES = 128 * 1024 * 1024;
const MAX_DESCRIPTION_BYTES = 4096;
/** Même règle que pkgname (metadata.ts). */
const NAME = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const INDEX_LINE = /^([A-Za-z]):(.*)$/;
const utf8 = new TextDecoder('utf-8', { fatal: true });

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', reason);

async function singleMember(bytes: Uint8Array, maxOutputBytes: number, options: ParseOptions): Promise<Uint8Array> {
  const member = await readGzipMember(new BufferSource(bytes), 0, { maxOutputBytes, signal: options.signal });
  if (member.length !== bytes.length) throw invalid('contenu APK : un seul membre gzip attendu');
  return member.data;
}

function tarEntries(data: Uint8Array, maxEntryBytes: number, requireEndMarker: boolean, options: ParseOptions) {
  return parseTar(data, {
    maxEntries: options.limits.maxArchiveEntries,
    maxEntryBytes,
    maxExtendedHeaderBytes: options.limits.maxFieldBytes,
    requireEndMarker,
    signal: options.signal,
  });
}

/** apk-package : membre contrôle compressé (`.PKGINFO` et scripts seulement) ; rend `pkgname`. */
export async function readApkControlMember(bytes: Uint8Array, options: ParseOptions): Promise<{ name: string }> {
  throwIfAborted(options.signal);
  const data = await singleMember(bytes, options.limits.maxControlBytes, options);
  const files = readControlFiles(tarEntries(data, options.limits.maxControlBytes, false, options));
  const pkginfo = files.get('.PKGINFO');
  if (pkginfo === undefined) throw invalid('paquet APK : .PKGINFO absent');
  return { name: readApkMetadata(parsePkgInfo(pkginfo, options.limits)).name };
}

/**
 * apk-index : tar avec exactement `DESCRIPTION` puis `APKINDEX` (fichiers ordinaires) et ses blocs de
 * fin (`apk index`) ; rend le nom `P:` de chaque bloc de l'APKINDEX.
 */
export async function readApkIndexArchive(bytes: Uint8Array, options: ParseOptions): Promise<{ names: string[] }> {
  throwIfAborted(options.signal);
  const data = await singleMember(bytes, MAX_APKINDEX_BYTES, options);
  const entries = tarEntries(data, MAX_APKINDEX_BYTES, true, options);
  const [description, index] = entries;
  if (entries.length !== 2 || !isFile(description, 'DESCRIPTION') || !isFile(index, 'APKINDEX')) {
    throw invalid('APKINDEX.tar.gz : exactement DESCRIPTION puis APKINDEX attendus');
  }
  if (description.data.length > MAX_DESCRIPTION_BYTES || hasForbiddenCharacter(decode(description.data))) {
    throw invalid('APKINDEX.tar.gz : DESCRIPTION invalide');
  }
  return { names: indexNames(decode(index.data)) };
}

function isFile(entry: TarEntry | undefined, path: string): entry is TarEntry {
  return entry !== undefined && entry.type === 'file' && entry.path === path;
}

function decode(bytes: Uint8Array): string {
  try {
    return utf8.decode(bytes);
  } catch {
    throw invalid('APKINDEX.tar.gz : UTF-8 invalide');
  }
}

/** Blocs séparés par une ligne vide ; lignes `X:valeur`, chaque lettre au plus une fois, `P:` obligatoire. */
function indexNames(text: string): string[] {
  const names: string[] = [];
  let block = new Map<string, string>();
  const close = () => {
    if (block.size === 0) return;
    const name = block.get('P');
    if (name === undefined || !NAME.test(name)) throw invalid('APKINDEX : bloc sans nom de paquet valide');
    names.push(name);
    block = new Map();
  };
  for (const line of text.split('\n')) {
    if (line === '') {
      close();
      continue;
    }
    const match = INDEX_LINE.exec(line);
    if (match === null || hasForbiddenCharacter(line)) throw invalid('APKINDEX : ligne mal formée');
    const [, letter = '', value = ''] = match;
    if (block.has(letter)) throw invalid('APKINDEX : lettre répétée dans un bloc');
    block.set(letter, value);
  }
  close();
  return names;
}
