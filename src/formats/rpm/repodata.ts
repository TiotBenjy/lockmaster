// Fichiers primary.xml, filelists.xml et other.xml d'un dépôt RPM (docs/03 §3.3), même contenu que
// createrepo_c (src/xml_file.c, xml_dump_primary.c, xml_dump_filelists.c, xml_dump_other.c) ; les écarts
// voulus sont justifiés dans docs/03 §3.3. Chaque générateur rend l'en-tête du document, un ou plusieurs
// morceaux par paquet, puis la fin : l'appelant hache et compresse au fil de l'eau, sans jamais tenir le
// document, ni même un paquet, en une seule chaîne.
// Paquets triés par (nom, version, architecture, empreinte) : mêmes paquets, mêmes octets.

import type { RpmChangelog, RpmIndex, RpmIndexRelation, RpmVersionOperator } from '#domain/package-index.types.js';
import { FormatError } from '../common/errors.js';
import { RPM_ARCH, RPM_NAME } from './metadata.js';
import { isPrimaryFile } from './primary-file.js';
import type { RpmIdentity, RpmRepodataEntry } from './repodata.types.js';
import type { RepomdDataType } from './repomd.types.js';
import { publishedRequires } from './requires.js';
import { compareRpmEvr, formatRpmEvr, parseRpmEvr } from './version.js';
import { emptyElement, textElement } from './xml.js';

const XML_HEADER = '<?xml version="1.0" encoding="UTF-8"?>\n';
const NAMESPACE = 'http://linux.duke.edu/metadata';
/** Taille à partir de laquelle un morceau est rendu, pour qu'un gros paquet reste loin des limites de V8. */
const CHUNK_LENGTH = 64 * 1024;
/** Fichiers parcourus entre deux pauses : primary.xml peut n'en retenir aucun sur des centaines de milliers. */
const FILES_PER_PAUSE = 8192;
/** Ligne sans contenu, qu'aucun élément ne produit. */
const PAUSE = '';
const SHA256 = /^[0-9a-f]{64}$/;
// Même règle que les segments de chemin publiés (src/infra/storage/paths.ts).
const HREF = /^(?:[A-Za-z0-9_][A-Za-z0-9._+~^-]*\/)*[A-Za-z0-9_][A-Za-z0-9._+~^-]*\.rpm$/;

const OPERATORS: Readonly<Record<RpmVersionOperator, string>> = { lt: 'LT', le: 'LE', eq: 'EQ', ge: 'GE', gt: 'GT' };

/** Identité relue dans les champs de contrôle et revalidée : ils reviennent de la base. */
interface Package {
  readonly entry: RpmRepodataEntry;
  readonly index: RpmIndex;
  readonly name: string;
  readonly arch: string;
  readonly epoch: number;
  readonly version: string;
  readonly release: string;
  readonly evr: string;
}

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `repodata : ${reason}`);

function identify(entry: RpmRepodataEntry): Package {
  const { control, index } = entry;
  if (index === undefined) throw invalid("données d'index absentes");
  const name = control['Name'] ?? '';
  const arch = control['Arch'] ?? '';
  if (!RPM_NAME.test(name)) throw invalid('Name');
  if (!RPM_ARCH.test(arch)) throw invalid('Arch');
  const evr = formatRpmEvr({
    epoch: Number(control['Epoch'] ?? '0'),
    version: control['Version'] ?? '',
    release: control['Release'] ?? '',
  });
  const { epoch, version, release } = parseRpmEvr(evr);
  if (release === '') throw invalid('Release');
  if (!SHA256.test(entry.digests.sha256)) throw invalid('empreinte sha256');
  if (!Number.isSafeInteger(entry.size) || entry.size <= 0) throw invalid('taille');
  if (!HREF.test(entry.href)) throw invalid('location');
  return { entry, index, name, arch, epoch, version, release, evr };
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Ordre des paquets dans chaque document : le même pour tout appelant, qu'il tienne ou non tous les paquets. */
export function compareRpmIdentity(a: RpmIdentity, b: RpmIdentity): number {
  return (
    byCodeUnit(a.name, b.name) ||
    compareRpmEvr(a.version, b.version) ||
    byCodeUnit(a.arch, b.arch) ||
    byCodeUnit(a.sha256, b.sha256)
  );
}

function identityOf({ name, evr, arch, entry }: Package): RpmIdentity {
  return { name, version: evr, arch, sha256: entry.digests.sha256 };
}

function sortedPackages(entries: readonly RpmRepodataEntry[]): Package[] {
  return entries
    .map(identify)
    .sort((a, b) => compareRpmIdentity(identityOf(a), identityOf(b)) || byCodeUnit(a.entry.href, b.entry.href));
}

/**
 * Une ligne par élément, réunies en morceaux de taille bornée. PAUSE devient un morceau vide : l'appelant n'a rien à
 * écrire, mais peut rendre la main.
 */
function* chunksOf(lines: Iterable<string>): Generator<string> {
  let chunk = '';
  for (const line of lines) {
    if (line === PAUSE) {
      yield '';
      continue;
    }
    chunk += `${line}\n`;
    if (chunk.length < CHUNK_LENGTH) continue;
    yield chunk;
    chunk = '';
  }
  if (chunk !== '') yield chunk;
}

interface DocumentShape {
  readonly root: string;
  readonly namespaces: string;
  readonly describe: (pkg: Package) => Iterable<string>;
}

const DOCUMENTS: Readonly<Record<RepomdDataType, DocumentShape>> = {
  primary: {
    root: 'metadata',
    namespaces: `xmlns="${NAMESPACE}/common" xmlns:rpm="${NAMESPACE}/rpm"`,
    describe: primaryPackage,
  },
  filelists: { root: 'filelists', namespaces: `xmlns="${NAMESPACE}/filelists"`, describe: filelistsPackage },
  other: { root: 'otherdata', namespaces: `xmlns="${NAMESPACE}/other"`, describe: otherPackage },
};

/** Début d'un document de `count` paquets. */
export function repodataOpening(type: RepomdDataType, count: number): string {
  const { root, namespaces } = DOCUMENTS[type];
  return `${XML_HEADER}<${root} ${namespaces} packages="${count}">\n`;
}

/** Élément `package` d'un paquet, à écrire dans l'ordre de `compareRpmIdentity`. Un morceau peut être vide. */
export function repodataPackage(type: RepomdDataType, entry: RpmRepodataEntry): Generator<string> {
  return chunksOf(DOCUMENTS[type].describe(identify(entry)));
}

export function repodataClosing(type: RepomdDataType): string {
  return `</${DOCUMENTS[type].root}>\n`;
}

/** Document complet : racine avec le nombre de paquets, un élément `package` par paquet. */
function* repodataDocument(type: RepomdDataType, entries: readonly RpmRepodataEntry[]): Generator<string> {
  const packages = sortedPackages(entries);
  yield repodataOpening(type, packages.length);
  for (const pkg of packages) yield* chunksOf(DOCUMENTS[type].describe(pkg));
  yield repodataClosing(type);
}

export function rpmPrimaryXml(entries: readonly RpmRepodataEntry[]): Generator<string> {
  return repodataDocument('primary', entries);
}

export function rpmFilelistsXml(entries: readonly RpmRepodataEntry[]): Generator<string> {
  return repodataDocument('filelists', entries);
}

export function rpmOtherXml(entries: readonly RpmRepodataEntry[]): Generator<string> {
  return repodataDocument('other', entries);
}

function* filelistsPackage(pkg: Package): Generator<string> {
  yield openPackage(pkg);
  yield versionElement(pkg);
  yield* fileElements(pkg, () => true);
  yield '</package>';
}

function* otherPackage(pkg: Package): Generator<string> {
  yield openPackage(pkg);
  yield versionElement(pkg);
  yield* changelogElements(pkg.index.changelogs);
  yield '</package>';
}

function* primaryPackage(pkg: Package): Generator<string> {
  yield* identityElements(pkg);
  yield '<format>';
  yield* formatElements(pkg);
  yield '</format>';
  yield '</package>';
}

function identityElements(pkg: Package): string[] {
  const { index } = pkg;
  const { control, digests, href, size } = pkg.entry;
  const field = (name: string): string => control[name] ?? '';
  return [
    '<package type="rpm">',
    textElement('name', pkg.name),
    textElement('arch', pkg.arch),
    versionElement(pkg),
    textElement('checksum', digests.sha256, { type: 'sha256', pkgid: 'YES' }),
    textElement('summary', field('Summary')),
    textElement('description', field('Description')),
    textElement('packager', field('Packager')),
    textElement('url', field('Url')),
    // createrepo_c écrit dans `file` la date de modification du fichier, qui n'a pas de sens ici.
    emptyElement('time', { file: index.buildTime, build: index.buildTime }),
    emptyElement('size', { package: size, installed: index.installedSize, archive: index.archiveSize }),
    emptyElement('location', { href }),
  ];
}

function* formatElements(pkg: Package): Generator<string> {
  const { entry, index } = pkg;
  const field = (name: string): string => entry.control[name] ?? '';
  yield textElement('rpm:license', field('License'));
  yield textElement('rpm:vendor', field('Vendor'));
  yield textElement('rpm:group', field('Group'));
  yield textElement('rpm:buildhost', field('BuildHost'));
  yield textElement('rpm:sourcerpm', field('SourceRpm'));
  yield emptyElement('rpm:header-range', index.headerRange);
  yield* relationElements('rpm:provides', index.relations.provides);
  yield* relationElements('rpm:requires', publishedRequires(index.relations, entry.files));
  yield* relationElements('rpm:conflicts', index.relations.conflicts);
  yield* relationElements('rpm:obsoletes', index.relations.obsoletes);
  yield* relationElements('rpm:suggests', index.relations.suggests);
  yield* relationElements('rpm:enhances', index.relations.enhances);
  yield* relationElements('rpm:recommends', index.relations.recommends);
  yield* relationElements('rpm:supplements', index.relations.supplements);
  yield* fileElements(pkg, isPrimaryFile);
}

function openPackage(pkg: Package): string {
  // Les trois valeurs sont validées par identify : aucune n'a de caractère à échapper.
  return `<package pkgid="${pkg.entry.digests.sha256}" name="${pkg.name}" arch="${pkg.arch}">`;
}

function versionElement(pkg: Package): string {
  return emptyElement('version', { epoch: pkg.epoch, ver: pkg.version, rel: pkg.release });
}

function* relationElements(element: string, relations: readonly RpmIndexRelation[]): Generator<string> {
  if (relations.length === 0) return;
  yield `<${element}>`;
  for (const relation of relations) yield relationEntry(relation);
  yield `</${element}>`;
}

function relationEntry(relation: RpmIndexRelation): string {
  const { operator } = relation;
  return emptyElement('rpm:entry', {
    name: relation.name,
    flags: operator === undefined ? undefined : OPERATORS[operator],
    epoch: relation.epoch,
    ver: relation.version,
    rel: relation.release,
    pre: relation.pre === true ? 1 : undefined,
  });
}

/** Fichiers retenus, dans l'ordre de l'en-tête. */
function* fileElements({ entry, index }: Package, isListed: (path: string) => boolean): Generator<string> {
  const directories = new Set(index.directories);
  const ghosts = new Set(index.ghosts);
  for (const [position, path] of entry.files.entries()) {
    if (position % FILES_PER_PAUSE === FILES_PER_PAUSE - 1) yield PAUSE;
    if (!isListed(path)) continue;
    let type: string | undefined;
    if (directories.has(position)) type = 'dir';
    else if (ghosts.has(position)) type = 'ghost';
    yield textElement('file', path, { type });
  }
}

/**
 * Du plus ancien au plus récent, comme createrepo_c. Les dates d'un paquet y sont rendues distinctes : rpm
 * date un changelog au jour près, et une entrée plus récente de même date que la suivante est avancée d'une
 * seconde, de proche en proche (src/parsehdr.c).
 */
function changelogElements(changelogs: readonly RpmChangelog[]): string[] {
  const elements: string[] = [];
  let previous: { time: number; date: number } | undefined;
  for (const { author, time, text } of [...changelogs].reverse()) {
    let date = time;
    // Une date plus ancienne que celle de l'entrée précédente (changelog non trié) est écrite telle quelle.
    if (previous !== undefined && time >= previous.time && time <= previous.date) date = previous.date + 1;
    previous = { time, date };
    elements.push(textElement('changelog', text, { author: author.replace(/ +$/, ''), date }));
  }
  return elements;
}
