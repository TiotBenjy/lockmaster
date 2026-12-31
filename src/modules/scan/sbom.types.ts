import type { SupportedDistro } from '#domain/distribution.types.js';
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

/** Distribution prise en charge par l'analyse CVE (liste fermée : src/domain/distribution.ts). */
export type SbomDistro = SupportedDistro;
