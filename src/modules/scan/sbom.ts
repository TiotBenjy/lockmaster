import { LockmasterError } from '#domain/errors.js';
import type { PackageFormatName } from '#domain/package.js';
import type { CycloneDxBom, SbomDistro, SbomPackage } from './sbom.types.js';

// SBOM CycloneDX 1.5 d'un paquet (ADR-0005, docs/04 §2.4) : fonction pure et déterministe, le document est
// stocké et réanalysé chaque jour. Tout ce que Grype utilise est dans le purl : distribution, epoch,
// paquet source (`upstream`). Aucun composant `operating-system` : la distribution rendue par Grype vient
// alors du paquet lui-même, ce qui prouve qu'il l'a lu (vérifié dans grype-output.ts).

/**
 * Distributions connues, par format : identifiant (`ID` de /etc/os-release) -> nom rendu par Grype. Liste
 * fermée : pour une distribution qu'il ne connaît pas, Grype sort à 0 sans aucun résultat.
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

/** `<nom>-<version numérique>` : sans version, Grype cherche dans toutes les versions ou dans aucune. */
const DISTRO_ID = /^([a-z]+)-(\d+(?:\.\d+){0,2})$/;
const EPOCH_PREFIX = /^(\d+):(.+)$/;
const PURL = /^pkg:(deb|rpm|apk)\/[^?#]+\?([^#]+)$/;

/** Construit le SBOM d'un paquet ; lève SBOM_DISTRO_UNSUPPORTED si l'analyse CVE ne couvre pas la distribution. */
export function buildSbom(pkg: SbomPackage, distroId: string): CycloneDxBom {
  if (readDistro(pkg.format, distroId) === undefined) {
    throw new LockmasterError(
      'SBOM_DISTRO_UNSUPPORTED',
      `distribution non prise en charge par l'analyse CVE pour ce format (${JSON.stringify(distroId.slice(0, 64))})`,
    );
  }
  const purl = packageUrl(pkg, distroId);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    components: [{ type: 'library', 'bom-ref': 'package', name: pkg.name, version: pkg.version, purl }],
  };
}

/** Distribution inscrite dans le SBOM (relu de la base) ; lève SBOM_INVALID si elle manque ou est inconnue. */
export function sbomDistro(sbom: CycloneDxBom): SbomDistro {
  const match = PURL.exec(sbom.components[0].purl);
  const [distroId, ...others] = new URLSearchParams(match?.[2]).getAll('distro');
  if (match !== null && distroId !== undefined && others.length === 0) {
    const distro = readDistro(match[1] as PackageFormatName, distroId);
    if (distro !== undefined) return distro;
  }
  throw new LockmasterError('SBOM_INVALID', 'SBOM sans distribution reconnue');
}

function readDistro(format: PackageFormatName, id: string): SbomDistro | undefined {
  const [, name = '', version = ''] = DISTRO_ID.exec(id) ?? [];
  const grypeName = DISTROS[format].get(name);
  return grypeName === undefined ? undefined : { id, grypeName, version };
}

/** purl du paquet, chaque champ échappé : aucun ne peut ajouter de qualificatif ni changer la distribution. */
function packageUrl(pkg: SbomPackage, distroId: string): string {
  const namespace = distroId.slice(0, distroId.indexOf('-'));
  const { epoch, version } = splitEpoch(pkg);
  const qualifiers: [string, string][] = [
    ['arch', pkg.arch],
    ['distro', distroId],
  ];
  if (epoch !== undefined) qualifiers.push(['epoch', epoch]);
  const upstream = upstreamOf(pkg);
  if (upstream !== undefined) qualifiers.push(['upstream', upstream]);
  const query = qualifiers.map(([key, value]) => `${key}=${encodeURIComponent(value)}`).join('&');
  return `pkg:${pkg.format}/${namespace}/${encodeURIComponent(pkg.name)}@${encodeURIComponent(version)}?${query}`;
}

/** L'epoch d'un RPM est un qualificatif du purl ; celui d'un paquet Debian reste dans la version. */
function splitEpoch(pkg: SbomPackage): { epoch: string | undefined; version: string } {
  const match = pkg.format === 'rpm' ? EPOCH_PREFIX.exec(pkg.version) : null;
  if (match === null) return { epoch: undefined, version: pkg.version };
  const [, epoch, version = pkg.version] = match;
  return { epoch, version };
}

/**
 * Paquet source, sous la forme attendue par Grype pour chaque format. Indispensable : les avis Debian,
 * Red Hat et Alpine visent le paquet source (`openssl`), pas le binaire (`libssl3`).
 */
function upstreamOf(pkg: SbomPackage): string | undefined {
  const { sourceName, sourceVersion } = pkg;
  if (sourceName === undefined || sourceName === pkg.name) return undefined;
  if (pkg.format === 'apk' || sourceVersion === undefined) return sourceName;
  return pkg.format === 'rpm' ? `${sourceName}-${sourceVersion}.src.rpm` : `${sourceName}@${sourceVersion}`;
}
