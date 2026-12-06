// Contenus présentés au signataire pour une signature RSA APK (ADR-0009, docs/03 §4.3). La signature
// porte sur les octets compressés d'un membre gzip : le membre contrôle d'un .apk (apk-package) ou le
// flux n°2 d'APKINDEX.tar.gz (apk-index). apk-tools 2.14 lit tous les membres comme un seul flux tar
// (src/io_gunzip.c, gzi_read) et un membre précédent non signé peut y décaler sa lecture : chaque lecteur
// exige un seul membre gzip couvrant tout le contenu et un tar canonique (common/tar-canonical.ts), puis
// rend les noms que la signature autoriserait, à comparer aux motifs liés à la clé.

import { FormatError, throwIfAborted } from '../common/errors.js';
import { readGzipMember } from '../common/gzip-member.js';
import { BufferSource } from '../common/source.js';
import { parseTar, type TarEntry } from '../common/tar.js';
import { isCanonicalTar } from '../common/tar-canonical.js';
import { hasForbiddenCharacter } from '../common/text.js';
import type { ParseOptions } from '../package-format.js';
import { readControlFiles } from './layout.js';
import { readApkMetadata } from './metadata.js';
import { parseApkDependencies, parsePkgInfo } from './pkginfo.js';

/** Noms qu'une signature autoriserait : le paquet lui-même, ses `provides` versionnés et ses `replaces`. */
export interface ApkClaims {
  /** Nom des paquets (P: ou pkgname), dans l'ordre. */
  readonly packages: readonly string[];
  /** Tous les noms à contrôler : paquets, provides versionnés hors espace de noms, replaces. */
  readonly names: readonly string[];
}

/** Taille décompressée maximale du flux n°2 d'un APKINDEX (100 000 paquets tiennent largement). */
export const MAX_APKINDEX_BYTES = 128 * 1024 * 1024;
const MAX_APKINDEX_PACKAGES = 500_000;
const MAX_DESCRIPTION_BYTES = 4096;
/** Même règle que pkgname (metadata.ts). */
const NAME = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const INDEX_LINE = /^([A-Za-z]):(.*)$/;
/**
 * Lignes qu'apk lirait comme une clé de .PKGINFO (src/package.c, découpe sur « = ») ou comme une ligne
 * d'APKINDEX (`X:valeur`, même clé RSA du dépôt pour apk-index). Un en-tête `.PKGINFO` ou `APKINDEX` à
 * cheval sur la frontière du membre de signature (non signé) fait lire à apk une tranche quelconque du
 * membre signé, où la dernière valeur d'une clé l'emporte : aucun fichier de contrôle autre que .PKGINFO
 * ne doit en contenir.
 */
const FOREIGN_LINE = /(?:^|\n)(?:[a-z][a-z0-9_]* = |[A-Za-z]:)/;
const CLAIMED_LINE = /^(?:pkgname|provides|replaces) = /;
const MIN_BYTES_AFTER_CLAIM = 769;
const utf8 = new TextDecoder('utf-8', { fatal: true });

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', reason);

async function singleMember(bytes: Uint8Array, maxOutputBytes: number, options: ParseOptions): Promise<Uint8Array> {
  const member = await readGzipMember(new BufferSource(bytes), 0, { maxOutputBytes, signal: options.signal });
  if (member.length !== bytes.length) throw invalid('contenu APK : un seul membre gzip attendu');
  return member.data;
}

function canonicalEntries(data: Uint8Array, maxEntryBytes: number, endMarker: boolean, options: ParseOptions) {
  const entries = parseTar(data, {
    maxEntries: options.limits.maxArchiveEntries,
    maxEntryBytes,
    maxExtendedHeaderBytes: options.limits.maxFieldBytes,
    requireEndMarker: endMarker,
    signal: options.signal,
  });
  if (!isCanonicalTar(data, entries, { endMarker })) throw invalid('contenu APK : tar hors de sa forme canonique');
  return entries;
}

/**
 * Noms revendiqués par des `provides` et des `replaces` : un provides versionné hors espace de noms
 * (`so:`, `cmd:`, `pc:`...) peut remplacer un vrai paquet à la résolution, un replaces écraser ses
 * fichiers. Les provides à espace de noms et les provides sans version ne sont pas contrôlés : leurs
 * noms désignent des bibliothèques ou des virtuels, pas des paquets (risque résiduel, ADR-0009).
 */
function relationNames(provides: readonly string[], replaces: readonly string[]): string[] {
  const provided = parseApkDependencies(provides);
  const replaced = parseApkDependencies(replaces);
  if (provided.conflicts.length > 0 || replaced.conflicts.length > 0)
    throw invalid('APK : provides ou replaces invalide');
  return [
    ...provided.depends.filter((relation) => relation.version !== undefined && !relation.name.includes(':')),
    ...replaced.depends,
  ].map((relation) => relation.name);
}

/**
 * La tranche relue par apk peut aussi s'arrêter au milieu d'une ligne, dont il lit alors le début
 * (apk_istream_get_delim rend le dernier segment sans délimiteur) : `pkgname = nginx-acme` deviendrait
 * `pkgname = nginx`. Après une ligne revendiquée, au moins 769 octets (512 + 257) restent dans .PKGINFO,
 * qui ne contient aucun octet nul : la lecture d'apk, décalée de 1 à 167 octets par rapport à nos
 * en-têtes, tombe alors sur un bloc non nul sans magie et échoue. Un bloc nul serait lu comme une fin
 * d'archive, et la tranche tronquée acceptée : d'où le refus des octets nuls, commentaires compris.
 */
function requireClaimsFarFromEnd(bytes: Uint8Array): void {
  if (bytes.includes(0)) throw invalid('paquet APK : octet nul dans .PKGINFO');
  for (let start = 0; start < bytes.length; ) {
    const newline = bytes.indexOf(0x0a, start);
    const end = newline < 0 ? bytes.length : newline + 1;
    const line = Buffer.from(bytes.subarray(start, end)).toString('latin1');
    if (CLAIMED_LINE.test(line) && bytes.length - end < MIN_BYTES_AFTER_CLAIM) {
      throw invalid('paquet APK : pkgname, provides ou replaces trop près de la fin de .PKGINFO');
    }
    start = end;
  }
}

/** apk-package : membre contrôle compressé (`.PKGINFO` et scripts seulement, tar canonique sans fin). */
export async function readApkControlMember(bytes: Uint8Array, options: ParseOptions): Promise<ApkClaims> {
  throwIfAborted(options.signal);
  const data = await singleMember(bytes, options.limits.maxControlBytes, options);
  const files = readControlFiles(canonicalEntries(data, options.limits.maxControlBytes, false, options));
  const pkginfo = files.get('.PKGINFO');
  if (pkginfo === undefined) throw invalid('paquet APK : .PKGINFO absent');
  for (const [path, content] of files) {
    if (path !== '.PKGINFO' && FOREIGN_LINE.test(Buffer.from(content).toString('latin1'))) {
      throw invalid("paquet APK : ligne de .PKGINFO ou d'APKINDEX dans un autre fichier de contrôle");
    }
  }
  requireClaimsFarFromEnd(pkginfo);
  const info = parsePkgInfo(pkginfo, options.limits);
  const { name } = readApkMetadata(info);
  return { packages: [name], names: [name, ...relationNames(info.all('provides'), info.all('replaces'))] };
}

/**
 * apk-index : tar canonique avec exactement `DESCRIPTION` puis `APKINDEX` et ses blocs de fin
 * (`apk index`, src/app_index.c) ; rend les noms de chaque bloc de l'APKINDEX.
 */
export async function readApkIndexArchive(bytes: Uint8Array, options: ParseOptions): Promise<ApkClaims> {
  throwIfAborted(options.signal);
  const data = await singleMember(bytes, MAX_APKINDEX_BYTES, options);
  const entries = canonicalEntries(data, MAX_APKINDEX_BYTES, true, options);
  const [description, index] = entries;
  if (entries.length !== 2 || !isFile(description, 'DESCRIPTION') || !isFile(index, 'APKINDEX')) {
    throw invalid('APKINDEX.tar.gz : exactement DESCRIPTION puis APKINDEX attendus');
  }
  if (description.data.length > MAX_DESCRIPTION_BYTES || hasForbiddenCharacter(decode(description.data))) {
    throw invalid('APKINDEX.tar.gz : DESCRIPTION invalide');
  }
  return indexClaims(decode(index.data));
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

/**
 * Blocs séparés par une ligne vide ; lignes `X:valeur`, chaque lettre au plus une fois (apk garderait
 * la dernière), `P:` obligatoire. `p:` et `r:` suivent la syntaxe de .PKGINFO, séparés par des blancs.
 */
function indexClaims(text: string): ApkClaims {
  const packages: string[] = [];
  const names: string[] = [];
  let block = new Map<string, string>();
  const close = () => {
    if (block.size === 0) return;
    const name = block.get('P');
    if (name === undefined || !NAME.test(name)) throw invalid('APKINDEX : bloc sans nom de paquet valide');
    if (packages.length >= MAX_APKINDEX_PACKAGES)
      throw new FormatError('FORMAT_LIMIT_EXCEEDED', 'APKINDEX : trop de paquets');
    packages.push(name);
    names.push(name, ...relationNames([block.get('p') ?? ''], [block.get('r') ?? '']));
    block = new Map();
  };
  for (let start = 0; start < text.length; ) {
    const newline = text.indexOf('\n', start);
    const end = newline < 0 ? text.length : newline;
    const line = text.slice(start, end);
    start = end + 1;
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
  return { packages, names };
}
