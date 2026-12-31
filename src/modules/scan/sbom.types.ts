import type { ParsedPackage } from '#domain/package.js';

// Types du SBOM CycloneDX (implémentation : sbom.ts, docs/04 §2.4).

/** Champs d'un paquet utiles à l'analyse CVE, tous validés par le parseur de son format. */
export type SbomPackage = Pick<ParsedPackage, 'format' | 'name' | 'version' | 'arch' | 'sourceName' | 'sourceVersion'>;

export interface CycloneDxComponent {
  readonly type: 'library';
  readonly 'bom-ref': string;
  readonly name: string;
  readonly version: string;
  readonly purl: string;
}

/** Sous-ensemble de CycloneDX 1.5 écrit par Lockmaster : un seul composant, le paquet. */
export interface CycloneDxBom {
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: '1.5';
  readonly version: 1;
  readonly components: readonly [CycloneDxComponent];
}

/** Distribution prise en charge par l'analyse CVE. */
export interface SbomDistro {
  /** Identifiant du dépôt : debian-12, rocky-9, alpine-3.20. */
  readonly id: string;
  /** Nom que Grype donne à cette distribution dans sa sortie (rocky -> rockylinux). */
  readonly grypeName: string;
  readonly version: string;
}
