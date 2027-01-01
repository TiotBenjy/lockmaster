import type { PackageVersionTable, RepositoryTable } from '../schema.js';

// Types des lectures du re-matching quotidien (docs/04 §5). Le code est dans rematch.ts.

/** Paquet approuvé à réanalyser : de quoi régénérer son SBOM, sans relire le binaire. */
export interface RematchCandidate {
  id: string;
  repoId: string;
  repoName: string;
  format: RepositoryTable['format'];
  /** Identifiant de distribution du dépôt (SBOM). */
  distro: string;
  /** Motifs `allowed_names` du dépôt (règle name-not-owned, recalculée). */
  allowedNames: string[];
  name: string;
  version: string;
  arch: string;
  sourceName: PackageVersionTable['source_name'];
  sourceVersion: PackageVersionTable['source_version'];
  /** Entrée dans l'état `approved` : relue dans la transaction, un paquet réapprouvé entre-temps est ignoré. */
  updatedAt: number;
}

/** Identité lisible d'un paquet approuvé, pour les rapports. */
export interface RematchPackageLabel {
  packageId: string;
  repoName: string;
  name: string;
  version: string;
  arch: string;
}

/** Paquet approuvé et le résumé JSON brut de sa dernière évaluation de politique. */
export interface RematchSummaryRow extends RematchPackageLabel {
  summary: string;
  evaluatedAt: number;
}

/** Série d'échecs ouverte : code stable du premier échec et sa date. */
export interface RematchFailureMark {
  code: string;
  failedAt: number;
}
