import { buildSbom } from '#scan/sbom.js';
import type { CycloneDxBom, SbomPackage } from '#scan/sbom.types.js';

// Paquets connus pour l'analyse CVE : une version vulnérable et la version qui corrige la même CVE. CVE
// anciennes, dont l'avis de la distribution est clos : le résultat ne dépend pas de la base du jour. Chaque
// CVE vise le paquet source `openssl` : elle n'est trouvée que si le SBOM le nomme.

function opensslPackage(format: SbomPackage['format'], name: string, arch: string, version: string): SbomPackage {
  const sourceVersion = version.replace(/^\d+:/, '');
  return { format, name, version, arch, sourceName: 'openssl', sourceVersion };
}
const deb = (version: string) => opensslPackage('deb', 'libssl3', 'amd64', version);
const rpm = (version: string) => opensslPackage('rpm', 'openssl-libs', 'x86_64', version);
const apk = (version: string) => opensslPackage('apk', 'libcrypto3', 'x86_64', version);

export const VULN_SAMPLES = {
  deb: {
    distro: 'debian-12',
    vulnId: 'CVE-2023-5363',
    vulnerable: deb('3.0.9-1'),
    fixed: deb('3.0.11-1~deb12u2'),
  },
  rpm: {
    distro: 'rocky-9',
    vulnId: 'CVE-2023-0286',
    vulnerable: rpm('1:3.0.1-43.el9_0'),
    fixed: rpm('1:3.0.1-47.el9_1'),
  },
  apk: {
    distro: 'alpine-3.20',
    vulnId: 'CVE-2024-4741',
    vulnerable: apk('3.3.0-r1'),
    fixed: apk('3.3.0-r3'),
  },
} as const;

/**
 * Paquet Debian 12 construit depuis la source `less` 590-2, dont les CVE sont hautes ou moindres et jamais
 * critiques : la politique par défaut le met en revue sans le bloquer (pas de règle critical-fixable). La CVE
 * visée est ancienne et close (corrigée en 590-2+deb12u1).
 */
export const REVIEW_SAMPLE = {
  vulnId: 'CVE-2022-48624',
  sourceName: 'less',
  version: '590-2',
} as const;

/** Paquet absent de toute base de vulnérabilités. */
export const UNKNOWN_PACKAGE: SbomPackage = {
  format: 'deb',
  name: 'lockmaster-inconnu',
  version: '1.0-1',
  arch: 'amd64',
};

/** Distribution bien formée mais absente de la base : Grype sort à 0 sans résultat. */
export const UNCOVERED_DISTRO = 'debian-99';

export function vulnerableSbom(format: keyof typeof VULN_SAMPLES): CycloneDxBom {
  return buildSbom(VULN_SAMPLES[format].vulnerable, VULN_SAMPLES[format].distro);
}

export function fixedSbom(format: keyof typeof VULN_SAMPLES): CycloneDxBom {
  return buildSbom(VULN_SAMPLES[format].fixed, VULN_SAMPLES[format].distro);
}
