// APKINDEX d'un dépôt (docs/03 §4.3). Lettres et ordre relevés dans la sortie d'`apk index` d'apk-tools
// 2.14.4 (Alpine 3.20) et 2.14.12 (3.22). Chaque bloc est construit depuis une liste de clés AUTORISÉES de
// .PKGINFO, jamais par recopie : `replaces`, `triggers` et toute clé inconnue n'y entrent pas.
//
// Le signataire refuse l'index entier pour un seul caractère inattendu (signing-input.ts) : le mot « ustar »
// hors d'un en-tête tar (que control-guard.ts refuse déjà à l'upload), ou un séparateur de ligne Unicode. Un
// texte informatif (description, licence...) qui ne peut pas être écrit est omis du bloc et signalé ; un champ
// qui change l'identité ou la résolution du paquet n'est jamais omis, le paquet est refusé.

import { gzipSync } from 'node:zlib';
import { APK_ARCH, MAX_SIGNED_NAME_LENGTH } from '#domain/signing-key.js';
import { FormatError } from '../common/errors.js';
import { DEFAULT_LIMITS } from '../common/limits.js';
import { writeCanonicalTar } from '../common/tar-canonical.js';
import { hasForbiddenCharacter } from '../common/text.js';
import type { ApkIndexBlock, ApkIndexEntry } from './index-builder.types.js';
import { APK_NAME } from './metadata.js';
import { parseApkDependencies } from './pkginfo.js';
import { claimedNames, MAX_DESCRIPTION_BYTES } from './signing-input.js';
import { compareApkVersion, isValidApkVersion } from './version.js';

/**
 * Somme admise des `D:` x `p:` des paquets d'un index : environ 0,6 s par commande apk. Le plus gros index officiel
 * (community d'Alpine 3.22, 20 741 paquets) totalise 731 437. Budget de l'admission et seuil d'alerte de la publication.
 */
export const MAX_INDEX_RESOLUTION_COST = 4_194_304;
/**
 * Lignes d'un bloc hors relations : apk les réécrit dans un tampon de 2048 octets en installant le paquet et
 * échoue au-delà (« Metadata for package ... is too long », seuil mesuré sur 2.14.4 et 2.14.12).
 */
export const MAX_INDEX_METADATA_BYTES = 2048;
/**
 * Une ligne de plus de 128 Kio rend TOUT l'index illisible pour apk (« No buffer space available », mesuré
 * sur les mêmes versions) : la limite d'un champ de contrôle laisse de la marge.
 */
const MAX_RELATION_BYTES = DEFAULT_LIMITS.maxFieldBytes;

/**
 * Nombre de relations par champ. Maximums des paquets officiels d'Alpine 3.20 et 3.22, main et community :
 * 396, 1152 et 7.
 */
const MAX_RELATIONS = { depend: 512, provides: 2048, install_if: 64 } as const;
/**
 * (nombre de D:) x (nombre de p:) d'un paquet : au chargement de l'index, c'est ce que chaque commande apk du
 * client paie pour lui, même jamais installé. 4000 x 4000 prennent 2,5 s, soit environ 0,15 µs par paire (mesuré
 * sur 2.14.4 et 2.14.12). Maximum officiel : 396 x 396 = 156 816.
 */
const MAX_RESOLUTION_COST = 262_144;
/**
 * Une relation entière, version comprise : apk plante en signalant une dépendance absente de 300 octets
 * (« Segmentation fault »), pas de 256 (mesuré sur les mêmes versions). Maximum officiel : 212.
 */
const MAX_SINGLE_RELATION_BYTES = 255;
/**
 * `replaces` n'est pas dans l'index, mais un paquet qui le dépasse ne doit pas être publié. apk écrit chaque
 * paquet de /lib/apk/db/installed par un tampon de 5120 octets, vidé après la première ligne `F:` : `r:`
 * (replaces), `q:`, `s:`, `f:`, le chemin du premier dossier (borné par directory-path.ts) et ses droits s'y
 * partagent la place, avec les lignes des paquets sans dossier qui précèdent. Au-delà, la base des paquets installés
 * est tronquée, avec un code de retour 0 (mesuré sur 2.14.4 et 2.14.12, docs/03 §4.3). Maximum officiel : 324
 * (Alpine 3.20 et 3.22, main et community). Borne plus basse sans dossier : directoryless-replaces.ts.
 */
const MAX_REPLACES_BYTES = 768;

/** Nom d'un fichier sur une cible ; `<nom>-<version>.apk` est le nom qu'apk demande. */
const MAX_FILE_NAME_BYTES = 255;

/** Ligne `C:` : `Q1` puis un sha1 en base64. */
export const APK_INDEX_CHECKSUM = /^Q1[A-Za-z0-9+/]{27}=$/;
const NUMBER = /^\d{1,15}$/;
/** Caractères que le lecteur du signataire prend pour une fin de ligne. */
const LINE_SEPARATOR = /[\u2028\u2029]/;
const TAR_MAGIC = 'ustar';

/** Nombres recopiés s'ils sont présents. */
const NUMBERS = { t: 'builddate', k: 'provider_priority' } as const;
/** Textes informatifs, du plus utile au moins utile : les derniers sont omis si la place manque. */
const TEXTS = { o: 'origin', T: 'pkgdesc', U: 'url', L: 'license', m: 'maintainer', c: 'commit' } as const;
const RELATIONS = [
  ['D', 'depend'],
  ['p', 'provides'],
  ['i', 'install_if'],
] as const;
const LINE_ORDER = [...'CPVASITULomtckDpi'];

const invalid = (reason: string) => new FormatError('FORMAT_INVALID', `APKINDEX : ${reason}`);
const exceeded = (reason: string) => new FormatError('FORMAT_LIMIT_EXCEEDED', `APKINDEX : ${reason}`);

/** Vrai si le lecteur strict du signataire accepte `value` dans une ligne. */
function isWritable(value: string): boolean {
  return !value.includes(TAR_MAGIC) && !hasForbiddenCharacter(value) && !LINE_SEPARATOR.test(value);
}

/** Octets de la ligne `X:valeur`, saut de ligne compris. */
function lineBytes(value: string): number {
  return 'X:\n'.length + Buffer.byteLength(value);
}

/** Le signataire refuserait l'index entier pour un seul de ces noms. */
function assertSignableNames(names: readonly string[]): void {
  if (names.every((name) => name.length <= MAX_SIGNED_NAME_LENGTH)) return;
  throw exceeded(`nom revendiqué de plus de ${MAX_SIGNED_NAME_LENGTH} caractères`);
}

function requiredLines(entry: ApkIndexEntry): Map<string, string> {
  if (!APK_NAME.test(entry.name)) throw invalid('nom de paquet invalide');
  if (!isValidApkVersion(entry.version)) throw invalid('version invalide');
  assertSignableNames([entry.name]);
  if (Buffer.byteLength(`${entry.name}-${entry.version}.apk`) > MAX_FILE_NAME_BYTES) {
    throw exceeded(`nom de fichier de plus de ${MAX_FILE_NAME_BYTES} octets`);
  }
  if (!APK_ARCH.test(entry.arch)) throw invalid('architecture invalide');
  if (!APK_INDEX_CHECKSUM.test(entry.indexChecksum)) throw invalid('identifiant C: invalide');
  if (!Number.isSafeInteger(entry.size) || entry.size <= 0) throw invalid('taille de fichier invalide');
  const lines = new Map([
    ['C', entry.indexChecksum],
    ['P', entry.name],
    ['V', entry.version],
    ['A', entry.arch],
    ['S', String(entry.size)],
    ['I', entry.control['size'] ?? '0'],
  ]);
  for (const [letter, key] of Object.entries(NUMBERS)) {
    const value = entry.control[key];
    if (value !== undefined) lines.set(letter, value);
  }
  for (const letter of ['I', ...Object.keys(NUMBERS)]) {
    const value = lines.get(letter);
    if (value !== undefined && !NUMBER.test(value)) throw invalid(`nombre ${letter}: invalide`);
  }
  for (const [letter, value] of lines) {
    if (!isWritable(value)) throw invalid(`le champ ${letter}: contient « ${TAR_MAGIC} », que le signataire refuse`);
  }
  return lines;
}

/** Ajoute les textes qui tiennent dans le tampon d'apk ; rend les clés de ceux qui sont omis. */
function addTexts(lines: Map<string, string>, entry: ApkIndexEntry): string[] {
  let used = 0;
  for (const value of lines.values()) used += lineBytes(value);
  if (used > MAX_INDEX_METADATA_BYTES) throw invalid('nom ou version trop longs pour apk');
  const omitted: string[] = [];
  for (const [letter, key] of Object.entries(TEXTS)) {
    const value = entry.control[key];
    if (value === undefined || value === '') continue;
    const fits = used + lineBytes(value) <= MAX_INDEX_METADATA_BYTES;
    if (!fits || !isWritable(value)) {
      omitted.push(key);
      continue;
    }
    lines.set(letter, value);
    used += lineBytes(value);
  }
  return omitted;
}

function assertEachRelationFits(key: string, relations: readonly string[]): void {
  if (relations.every((relation) => Buffer.byteLength(relation) <= MAX_SINGLE_RELATION_BYTES)) return;
  throw exceeded(`${key} : relation de plus de ${MAX_SINGLE_RELATION_BYTES} octets`);
}

function assertRelationLimits(key: keyof typeof MAX_RELATIONS, value: string): void {
  if (lineBytes(value) > MAX_RELATION_BYTES) throw exceeded(`${key} de plus de ${MAX_RELATION_BYTES} octets`);
  const relations = value.split(' ');
  if (relations.length > MAX_RELATIONS[key]) throw exceeded(`${key} : plus de ${MAX_RELATIONS[key]} relations`);
  assertEachRelationFits(key, relations);
}

function assertReplacesLimits(replaces: string): void {
  if (Buffer.byteLength(replaces) > MAX_REPLACES_BYTES)
    throw exceeded(`replaces de plus de ${MAX_REPLACES_BYTES} octets`);
  assertEachRelationFits('replaces', replaces.split(' '));
}

/** Nombre de relations d'une ligne, 0 si elle est absente. */
function relationCount(lines: ReadonlyMap<string, string>, letter: string): number {
  const value = lines.get(letter);
  if (value === undefined) return 0;
  return value.split(' ').length;
}

function resolutionCostOf(lines: ReadonlyMap<string, string>): number {
  const cost = relationCount(lines, 'D') * relationCount(lines, 'p');
  if (cost > MAX_RESOLUTION_COST) throw exceeded(`depend x provides : plus de ${MAX_RESOLUTION_COST} paires`);
  return cost;
}

function addRelations(lines: Map<string, string>, entry: ApkIndexEntry): void {
  for (const [letter, key] of RELATIONS) {
    const value = entry.control[key];
    if (value === undefined || value === '') continue;
    assertRelationLimits(key, value);
    const { conflicts } = parseApkDependencies([value]);
    if (key === 'provides' && conflicts.length > 0) throw invalid('provides en conflit');
    if (key === 'provides') assertSignableNames(claimedNames(value, ''));
    if (!isWritable(value)) throw invalid(`${key} contient « ${TAR_MAGIC} », que le signataire refuse`);
    lines.set(letter, value);
  }
}

/**
 * Bloc d'un paquet ; lève une FormatError si un champ nécessaire ne peut pas figurer dans un index signé, ou si
 * le paquet abîmerait la base d'apk chez le client.
 */
export function buildApkIndexBlock(entry: ApkIndexEntry): ApkIndexBlock {
  const lines = requiredLines(entry);
  const omitted = addTexts(lines, entry);
  addRelations(lines, entry);
  const resolutionCost = resolutionCostOf(lines);
  assertReplacesLimits(entry.control['replaces'] ?? '');
  const written = LINE_ORDER.filter((letter) => lines.has(letter));
  const text = written.map((letter) => `${letter}:${lines.get(letter)}\n`).join('');
  return { name: entry.name, version: entry.version, arch: entry.arch, text, omitted, resolutionCost };
}

function byCodeUnit(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/** Ordre total : nom, version apk, puis le texte, pour que les mêmes paquets donnent les mêmes octets. */
function compareBlocks(a: ApkIndexBlock, b: ApkIndexBlock): number {
  return byCodeUnit(a.name, b.name) || compareApkVersion(a.version, b.version) || byCodeUnit(a.text, b.text);
}

/** Flux gzip n°2 d'APKINDEX.tar.gz, celui que le signataire signe : tar canonique de DESCRIPTION puis APKINDEX. */
export function buildApkIndexArchive(description: string, blocks: readonly ApkIndexBlock[]): Uint8Array {
  const isValidDescription =
    description !== '' && isWritable(description) && Buffer.byteLength(description) <= MAX_DESCRIPTION_BYTES;
  if (!isValidDescription) throw invalid('DESCRIPTION invalide');
  const sorted = [...blocks].sort(compareBlocks);
  // Chaque bloc est suivi d'une ligne vide, le dernier compris (`apk index`).
  const index = sorted.map((block) => `${block.text}\n`).join('');
  const tar = writeCanonicalTar(
    [
      { path: 'DESCRIPTION', mode: 0o644, data: Buffer.from(description) },
      { path: 'APKINDEX', mode: 0o644, data: Buffer.from(index) },
    ],
    { endMarker: true },
  );
  // zlib n'écrit ni nom ni date dans l'en-tête gzip : mêmes paquets, mêmes octets.
  return gzipSync(tar, { level: 9 });
}
