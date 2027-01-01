// Métadonnées de l'en-tête principal d'un RPM binaire : identité (NAME, EPOCH, VERSION, RELEASE,
// ARCH), paquet source (SOURCERPM), relations (relations.ts), fichiers (DIRNAMES, BASENAMES, DIRINDEXES), scriptlets, compression du payload. Tout champ
// republié plus tard (primary.xml) est validé ici.

import type { Relation } from '#domain/package.js';
import { atNumber } from '../common/bytes.js';
import { asCompression, type Compression } from '../common/decompress.js';
import { FormatError } from '../common/errors.js';
import type { FormatLimits } from '../common/limits.js';
import { hasForbiddenCharacter, type TextRules } from '../common/text.js';
import type { RpmHeader } from './header.js';
import { DIRECTORY_TYPE, FILE_TYPE_MASK, perFile } from './inventory.js';
import { checkRelationTotals, readRelations } from './relations.js';
import { SCRIPTLETS, TAG } from './tags.js';
import { formatRpmEvr } from './version.js';
import { escapedXmlBytes } from './xml.js';

export interface RpmMetadata {
  readonly name: string;
  readonly version: string;
  readonly arch: string;
  readonly sourceName: string;
  readonly sourceVersion: string;
  readonly depends: readonly (readonly Relation[])[];
  readonly provides: readonly Relation[];
  readonly conflicts: readonly Relation[];
  readonly replaces: readonly Relation[];
  readonly files: readonly string[];
  readonly maintainerScripts: readonly string[];
  readonly control: Readonly<Record<string, string>>;
  /** Absente : PAYLOADCOMPRESSOR non écrit (`_binary_payload w0.ufdio`), voir `rpmInnerStreams`. */
  readonly compression: Compression | undefined;
}

const ROOT = '/';
/** Nom d'un paquet, comme l'écrit rpmbuild. */
export const RPM_NAME = /^[A-Za-z0-9_][A-Za-z0-9._+-]*$/;
export const RPM_ARCH = /^[A-Za-z0-9_]+$/;
const SOURCE_RPM = /^([A-Za-z0-9_][A-Za-z0-9._+-]*)-([A-Za-z0-9._+~^]+)-([A-Za-z0-9._+~^]+)\.(?:no)?src\.rpm$/;
/** Compresseurs écrits par rpmbuild (build/pack.c) ; rpm prend gzip quand le tag est absent (rpmte.c). */
const COMPRESSORS: Readonly<Record<string, string>> = {
  gzip: 'gzip',
  bzip2: 'bzip2',
  xz: 'xz',
  zstd: 'zstd',
  ufdio: 'none',
};

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM : ${reason}`);

export function readRpmMetadata(header: RpmHeader, limits: FormatLimits): RpmMetadata {
  const maxBytes = limits.rpmMaxFileNameBytes;
  const name = required(header, TAG.NAME, RPM_NAME, maxBytes);
  const version = required(header, TAG.VERSION, /^[A-Za-z0-9._+~^]+$/, maxBytes);
  const release = required(header, TAG.RELEASE, /^[A-Za-z0-9._+~^]+$/, maxBytes);
  const arch = required(header, TAG.ARCH, RPM_ARCH, maxBytes);
  // Un paquet accepté doit pouvoir être publié sous son nom.
  requireLength(`${name}-${version}-${release}.${arch}.rpm`, maxBytes, 'nom du fichier publié');
  const epochs = header.uint32(TAG.EPOCH);
  if (epochs.length > 1) throw invalid('EPOCH');
  const epoch = epochs[0];
  const source = SOURCE_RPM.exec(required(header, TAG.SOURCERPM, /^.+$/, maxBytes));
  if (source === null) throw invalid('SOURCERPM');
  checkRelationTotals(header, limits);
  return {
    name,
    version: formatRpmEvr({ epoch, version, release }),
    arch,
    sourceName: String(source[1]),
    sourceVersion: `${source[2]}-${source[3]}`,
    depends: readRelations(header, 'requires', limits).map((entry) => [entry.relation]),
    provides: readRelations(header, 'provides', limits).map((entry) => entry.relation),
    conflicts: readRelations(header, 'conflicts', limits).map((entry) => entry.relation),
    replaces: readRelations(header, 'obsoletes', limits).map((entry) => entry.relation),
    files: files(header, limits),
    maintainerScripts: SCRIPTLETS.filter(([, body, prog]) => header.has(body) || header.has(prog)).map(
      ([label]) => label,
    ),
    control: control(header, { name, epoch, version, release, arch }, limits),
    compression: payloadCompression(header),
  };
}

function required(header: RpmHeader, tag: number, pattern: RegExp, maxBytes: number): string {
  const value = header.string(tag);
  if (value === undefined) throw invalid(`tag ${tag} absent ou invalide`);
  requireLength(value, maxBytes, `tag ${tag}`);
  if (!pattern.test(value)) throw invalid(`tag ${tag} absent ou invalide`);
  return value;
}

function requireLength(value: string, maxBytes: number, label: string): void {
  if (Buffer.byteLength(value) <= maxBytes) return;
  throw new FormatError('FORMAT_LIMIT_EXCEEDED', `en-tête RPM : ${label} de plus de ${maxBytes} octets`);
}

function files(header: RpmHeader, limits: FormatLimits): string[] {
  const basenames = header.strings(TAG.BASENAMES);
  const dirnames = header.strings(TAG.DIRNAMES);
  const indexes = header.uint32(TAG.DIRINDEXES);
  if (basenames.length > limits.maxInstalledFiles) {
    throw new FormatError('FORMAT_LIMIT_EXCEEDED', `paquet RPM de plus de ${limits.maxInstalledFiles} fichiers`);
  }
  if (indexes.length !== basenames.length) throw invalid('liste de fichiers incohérente');
  checkPathSizes(dirnames, basenames, indexes, limits);
  if (!dirnames.every(isCanonicalDirectory)) throw invalid('dossier non canonique');
  const paths = basenames.map((basename, position) => {
    const directory = dirnames[atNumber(indexes, position)];
    if (directory === undefined) throw invalid('indice de dossier hors limites');
    const isRoot = directory === ROOT && basename === '';
    if (!isRoot && !isPlainSegment(basename)) throw invalid('nom de fichier invalide');
    return `${directory}${basename}`;
  });
  checkRootDirectory(header, paths);
  return paths;
}

/**
 * Tailles calculées avant de construire les chemins : un long dossier partagé se multiplie. La taille brute
 * d'un chemin passe avant son échappement, et un dossier n'est mesuré qu'à son premier fichier : refuser
 * un paquet ne coûte jamais plus que de mesurer les octets qu'il aurait eu le droit d'écrire.
 */
function checkPathSizes(
  dirnames: readonly string[],
  basenames: readonly string[],
  indexes: readonly number[],
  limits: FormatLimits,
): void {
  const tooLong = (): FormatError =>
    new FormatError('FORMAT_LIMIT_EXCEEDED', 'en-tête RPM : chemins installés trop longs');
  const directoryBytes = dirnames.map((directory) => Buffer.byteLength(directory));
  const directoryXmlBytes = new Map<number, number>();
  let xmlBytes = 0;
  basenames.forEach((basename, position) => {
    const index = atNumber(indexes, position);
    const directory = dirnames[index];
    if (directory === undefined) throw invalid('indice de dossier hors limites');
    if (atNumber(directoryBytes, index) + Buffer.byteLength(basename) > limits.rpmMaxPathBytes) throw tooLong();
    const measured = directoryXmlBytes.get(index) ?? escapedXmlBytes(directory, 'text');
    directoryXmlBytes.set(index, measured);
    xmlBytes += measured + escapedXmlBytes(basename, 'text');
    if (xmlBytes > limits.rpmMaxPathsXmlBytes) throw tooLong();
  });
}

/**
 * `/` s'écrit dossier `/` et nom de base vide (paquet `filesystem` de Rocky 9 et 10), seul nom vide admis.
 * Un lien ou un fichier à cet endroit, ou deux entrées aux droits différents, n'a pas de sens : refusé.
 */
function checkRootDirectory(header: RpmHeader, paths: readonly string[]): void {
  const position = paths.indexOf(ROOT);
  if (position === -1) return;
  if (paths.lastIndexOf(ROOT) !== position) throw invalid('dossier / en double');
  const modes = perFile(header.uint16(TAG.FILEMODES), paths.length, 'FILEMODES', false);
  const isDirectory = (atNumber(modes, position) & FILE_TYPE_MASK) === DIRECTORY_TYPE;
  if (!isDirectory) throw invalid("dossier / d'un autre type");
}

/**
 * Dossier absolu et canonique (`/`, `/usr/bin/`) : un chemin comme `/etc//cron.d/` ou `/etc/./cron.d/`,
 * que rpm installe dans `/etc/cron.d/`, échapperait sinon à l'inventaire des chemins sensibles (M4).
 */
function isCanonicalDirectory(directory: string): boolean {
  if (!directory.startsWith('/') || !directory.endsWith('/')) return false;
  return directory === ROOT || directory.slice(1, -1).split('/').every(isPlainSegment);
}

function isPlainSegment(segment: string): boolean {
  return (
    segment !== '' && segment !== '.' && segment !== '..' && !segment.includes('/') && !hasForbiddenCharacter(segment)
  );
}

function control(
  header: RpmHeader,
  identity: { name: string; epoch: number | undefined; version: string; release: string; arch: string },
  limits: FormatLimits,
): Record<string, string> {
  /** Texte informatif d'un tag, sur une ligne sauf la description, borné comme un champ de contrôle deb. */
  const textOf = (tag: number, rules: TextRules = {}): string | undefined => {
    const value = header.string(tag);
    if (value === undefined) return undefined;
    requireLength(value, limits.maxFieldBytes, `tag ${tag}`);
    if (hasForbiddenCharacter(value, rules)) throw invalid(`caractère interdit dans le tag ${tag}`);
    return value;
  };
  const fields: [string, string | undefined][] = [
    ['Name', identity.name],
    ['Epoch', identity.epoch === undefined ? undefined : String(identity.epoch)],
    ['Version', identity.version],
    ['Release', identity.release],
    ['Arch', identity.arch],
    ['Summary', textOf(TAG.SUMMARY)],
    ['Description', textOf(TAG.DESCRIPTION, { newline: true, tab: true })],
    ['License', textOf(TAG.LICENSE)],
    ['Group', textOf(TAG.GROUP)],
    ['Url', textOf(TAG.URL)],
    ['Vendor', textOf(TAG.VENDOR)],
    ['Packager', textOf(TAG.PACKAGER)],
    ['BuildHost', textOf(TAG.BUILDHOST)],
    ['BuildTime', header.uint32(TAG.BUILDTIME)[0]?.toString()],
    ['SourceRpm', header.string(TAG.SOURCERPM)],
    ['InstalledSize', (header.uint64(TAG.LONGSIZE)[0] ?? header.uint32(TAG.SIZE)[0])?.toString()],
  ];
  return Object.fromEntries(fields.filter((field): field is [string, string] => field[1] !== undefined));
}

function payloadCompression(header: RpmHeader): Compression | undefined {
  const format = header.string(TAG.PAYLOADFORMAT);
  if (format !== undefined && format !== 'cpio') throw invalid('format de payload autre que cpio');
  const name = header.string(TAG.PAYLOADCOMPRESSOR);
  return name === undefined ? undefined : asCompression(COMPRESSORS[name] ?? `non admis : ${name.length}`);
}
