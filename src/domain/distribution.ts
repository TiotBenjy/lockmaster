import type { SupportedDistro } from './distribution.types.js';
import type { PackageFormatName } from './package.js';

// Distributions couvertes par l'analyse CVE (docs/04 §2.4), partagées par la création de dépôt
// (src/domain/repository.ts) et le SBOM (src/modules/scan/sbom.ts). Un dépôt d'une distribution absente
// d'ici serait accepté puis chaque paquet finirait en erreur d'analyse : il est refusé dès sa création.

/**
 * Distributions connues, par format : identifiant (`ID` de /etc/os-release) -> nom rendu par Grype. Liste
 * fermée : pour une distribution qu'il ne connaît pas, Grype sort à 0 sans aucun résultat. Une `Map` et
 * non un objet : un identifiant comme `constructor` ne doit rien trouver dans le prototype.
 */
const DISTROS: Readonly<Record<PackageFormatName, ReadonlyMap<string, string>>> = {
  deb: new Map([
    ['debian', 'debian'],
    ['ubuntu', 'ubuntu'],
  ]),
  rpm: new Map([
    ['rocky', 'rockylinux'],
    ['almalinux', 'almalinux'],
    ['rhel', 'redhat'],
    ['centos', 'centos'],
    ['fedora', 'fedora'],
    ['ol', 'oraclelinux'],
    ['amzn', 'amazonlinux'],
  ]),
  apk: new Map([['alpine', 'alpine']]),
};

/**
 * `<nom>-<version numérique>` : sans version (`debian-sid`, `alpine-edge`, `centos-stream-9`), Grype
 * cherche dans toutes les versions ou dans aucune. La version majeure n'a pas de zéro en tête (`debian-012`
 * désignerait une version inexistante) ; les suivantes peuvent en avoir (`ubuntu-24.04`).
 */
const DISTRO_ID = /^([a-z]+)-([1-9]\d*(?:\.\d+){0,2})$/;

/** Distribution `id` si l'analyse CVE la couvre pour ce format, sinon `undefined`. */
export function supportedDistro(format: PackageFormatName, id: string): SupportedDistro | undefined {
  const match = DISTRO_ID.exec(id);
  if (match === null) return undefined;
  const [, name = '', version = ''] = match;
  const grypeName = DISTROS[format].get(name);
  if (grypeName === undefined) return undefined;
  return { id, grypeName, version };
}

/**
 * Vrai si `value` est le nom d'une distribution connue, tous formats confondus et sans tenir compte de la casse :
 * son identifiant ou le nom que lui donne Grype (`Debian`, `Ubuntu` et `Rocky` sont aussi leurs Origin).
 */
export function isDistributionName(value: string): boolean {
  const name = value.toLowerCase();
  return Object.values(DISTROS).some((known) => known.has(name) || [...known.values()].includes(name));
}

/** Noms de distribution acceptés pour un format, dans l'ordre de la liste (messages d'erreur). */
export function supportedDistroNames(format: PackageFormatName): readonly string[] {
  return [...DISTROS[format].keys()];
}
