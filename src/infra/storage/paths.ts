import { LockmasterError } from '#domain/errors.js';

// Chemins calculés à partir de données de paquets (CONVENTIONS.md, invariant 4 ; piège S9) : un blob est
// nommé par son sha256, un chemin publié est construit puis validé ici, et nulle part ailleurs. Tout
// segment refusé lève une erreur : aucun nettoyage silencieux qui changerait le nom.

const SHA256 = /^[0-9a-f]{64}$/;
// Segment : ASCII sans espace ni « : », premier caractère alphanumérique ou « _ » (donc ni « . », ni
// « .. », ni fichier caché). Couvre les noms et versions deb/rpm/apk (« + », « ~ », « ^ »).
const SEGMENT = /^[A-Za-z0-9_][A-Za-z0-9._+~^-]*$/;
const MAX_SEGMENT_BYTES = 255;
const MAX_PATH_BYTES = 1024;
const MAX_SEGMENTS = 16;

const invalidPath = (reason: string) =>
  new LockmasterError('PUBLISHED_PATH_INVALID', `chemin publié refusé : ${reason}`);

/** Rend `value` s'il s'agit d'un sha256 en hexadécimal minuscule, sinon lève BLOB_INVALID_ID. */
export function assertSha256(value: string): string {
  if (!SHA256.test(value)) throw new LockmasterError('BLOB_INVALID_ID', 'identifiant de blob invalide');
  return value;
}

/** Chemin d'un blob relatif au dossier des blobs : `sha256/ab/cd/<sha256>` (docs/08 §4 bis). */
export function blobRelativePath(sha256: string): string {
  assertSha256(sha256);
  return `sha256/${sha256.slice(0, 2)}/${sha256.slice(2, 4)}/${sha256}`;
}

function assertSegment(segment: string): void {
  if (segment.length > MAX_SEGMENT_BYTES) throw invalidPath('segment trop long');
  if (!SEGMENT.test(segment)) throw invalidPath(`segment non conforme (${JSON.stringify(segment.slice(0, 64))})`);
}

/** Valide un chemin publié relatif (sous public/ d'une cible) ; le rend inchangé s'il est conforme. */
export function assertPublishedPath(path: string): string {
  if (path.length > MAX_PATH_BYTES) throw invalidPath('chemin trop long');
  const segments = path.split('/');
  if (segments.length > MAX_SEGMENTS) throw invalidPath('trop de segments');
  for (const segment of segments) assertSegment(segment);
  return path;
}

/**
 * Valide le chemin d'un fichier de paquet du pool APT du dépôt `repoName` : `apt/<dépôt>/pool/.../*.deb`,
 * jamais un dossier ni un fichier d'un autre dépôt (une suppression sur une cible est récursive). RPM et
 * APK n'ont pas de dossier pool/ : APK a sa propre validation (assertApkPackagePath), celle de RPM viendra avec
 * sa publication (M5).
 */
export function assertPoolPackagePath(repoName: string, path: string): string {
  assertPublishedPath(path);
  const segments = path.split('/');
  // apt, dépôt, pool, composant, préfixe, source, fichier (docs/03 §2.2) : au moins un dossier sous pool/.
  const isUnderPool =
    segments.length >= 5 && segments[0] === 'apt' && segments[1] === repoName && segments[2] === 'pool';
  if (!isUnderPool) throw invalidPath(`hors du pool APT du dépôt ${repoName}`);
  if (!path.endsWith('.deb')) throw invalidPath("n'est pas un fichier de paquet");
  return path;
}

export interface DebPoolEntry {
  component: string;
  source: string;
  name: string;
  version: string;
  arch: string;
}

/** Préfixe du pool Debian : `libX` pour une source lib* (au moins 4 caractères), première lettre sinon. */
function poolPrefix(source: string): string {
  return source.startsWith('lib') && source.length > 3 ? source.slice(0, 4) : source.slice(0, 1);
}

// « _ » sépare nom, version et architecture dans le nom de fichier : il y est refusé, sinon deux paquets
// distincts (a + b_c, a_b + c) auraient le même chemin. Les regex Debian l'excluent déjà de ces champs.
const DEB_FILE_FIELD = /^[A-Za-z0-9][A-Za-z0-9.+~-]*$/;

/**
 * Résout la cible relative d'un lien symbolique publié (ADR-0003 : liens relatifs, internes à public/).
 * `link` est un chemin publié valide ; `target` est relatif au dossier du lien, fait de segments conformes
 * et de « .. ». Rend le chemin publié désigné ; lève si la cible est absolue ou sort de public/.
 */
export function resolvePublishedLink(link: string, target: string): string {
  assertPublishedPath(link);
  if (target.length === 0 || target.length > MAX_PATH_BYTES || target.startsWith('/')) {
    throw invalidPath('cible de lien absolue ou vide');
  }
  const resolved = link.split('/').slice(0, -1);
  let leading = true;
  for (const segment of target.split('/')) {
    if (segment === '..') {
      // « .. » seulement en tête : « x/.. » remonterait à travers un dossier qui pourrait être un lien.
      if (!leading || resolved.length === 0) throw invalidPath('cible de lien hors de public/ ou non canonique');
      resolved.pop();
    } else {
      leading = false;
      assertSegment(segment);
      resolved.push(segment);
    }
  }
  if (resolved.length === 0) throw invalidPath('cible de lien hors de public/');
  return assertPublishedPath(resolved.join('/'));
}

/** `pool/<composant>/<préfixe>/<source>/<nom>_<version sans epoch>_<arch>.deb` (docs/03 §2.2). */
export function debPoolPath(entry: DebPoolEntry): string {
  const version = entry.version.replace(/^[0-9]+:/, '');
  for (const segment of [entry.component, entry.source, entry.name, version, entry.arch]) assertSegment(segment);
  for (const field of [entry.name, version, entry.arch]) {
    if (!DEB_FILE_FIELD.test(field))
      throw invalidPath(`champ du nom de fichier non conforme (${JSON.stringify(field)})`);
  }
  const file = `${entry.name}_${version}_${entry.arch}.deb`;
  return assertPublishedPath(`pool/${entry.component}/${poolPrefix(entry.source)}/${entry.source}/${file}`);
}

export interface ApkArchDirectory {
  repo: string;
  channel: string;
  arch: string;
}

export interface ApkPackageEntry extends ApkArchDirectory {
  name: string;
  version: string;
}

// Même forme que src/domain/repository.ts ; le premier caractère exclut `_gen`, le dossier des
// générations.
const APK_CHANNEL = /^[a-z0-9][a-z0-9-]*$/;
const APK_ARCH = /^[a-z0-9_]+$/;
// `<nom>-<version>` ne se découpe que d'une façon : une version apk commence par un chiffre et n'a pas de
// tiret, sauf celui de sa révision finale `-r<n>`. Sinon deux paquets distincts auraient le même chemin.
const APK_VERSION = /^[0-9][A-Za-z0-9._~]*(?:-r[0-9]+)?$/;
const APK_FILE = /^[A-Za-z0-9][A-Za-z0-9._+-]*-[0-9][A-Za-z0-9._~]*(?:-r[0-9]+)?\.apk$/;

function apkArchDirectory({ repo, channel, arch }: ApkArchDirectory): string {
  if (!APK_CHANNEL.test(channel)) throw invalidPath('canal non conforme');
  return `apk/${repo}/${channel}/${arch}`;
}

/** `apk/<repo>/<canal>/<arch>/APKINDEX.tar.gz` : chemin lu par apk (docs/03 §4.2). */
export function apkIndexPath(directory: ApkArchDirectory): string {
  return assertPublishedPath(`${apkArchDirectory(directory)}/APKINDEX.tar.gz`);
}

/**
 * Valide le chemin d'un fichier de paquet du dépôt `repoName`, `apk/<repo>/<canal>/<arch>/<nom>-<version>.apk` :
 * jamais un dossier (une suppression sur une cible est récursive), un index, une génération ni un fichier
 * d'un autre dépôt. Le rend inchangé.
 */
export function assertApkPackagePath(repoName: string, path: string): string {
  const [format, repo, channel = '', arch = '', file = '', ...rest] = assertPublishedPath(path).split('/');
  if (format !== 'apk' || repo !== repoName) throw invalidPath('hors des paquets du dépôt apk');
  if (!APK_CHANNEL.test(channel) || !APK_ARCH.test(arch)) throw invalidPath('canal ou architecture apk non conforme');
  if (rest.length > 0 || !APK_FILE.test(file)) throw invalidPath("n'est pas un fichier de paquet apk");
  return path;
}

/**
 * Chemin publié d'un paquet. apk cherche le fichier dans le dossier que nomme le champ `A:` de l'index, donc
 * dans `noarch/` pour un paquet `noarch` (constaté sur apk-tools 2.14.4 et 2.14.12).
 */
export function apkPackagePath(entry: ApkPackageEntry): string {
  if (!APK_VERSION.test(entry.version)) throw invalidPath('version apk non conforme');
  return assertApkPackagePath(entry.repo, `${apkArchDirectory(entry)}/${entry.name}-${entry.version}.apk`);
}
