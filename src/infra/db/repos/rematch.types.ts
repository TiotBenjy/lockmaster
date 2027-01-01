import type { PackageVersionTable, RematchEscalationTable, RepositoryTable } from '../schema.js';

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

/** Identité lisible d'un paquet approuvé, pour l'observateur et les rapports. */
export interface RematchPackageLabel {
  packageId: string;
  repoName: string;
  name: string;
  version: string;
  arch: string;
}

/** Scan_run `policy` : identifiant (couples de policy_match) et résumé JSON brut. */
export interface PolicyRun {
  id: string;
  summary: string;
}

/** Aggravation en cours d'un paquet. */
export interface EscalationState {
  packageId: string;
  verdict: RematchEscalationTable['verdict'];
  /** Couples non acceptés regroupés par règle, en JSON, listes bornées par l'appelant. */
  unaccepted: string;
  escalatedAt: number;
}

/** Série d'échecs ouverte : code stable du premier échec et sa date. */
export interface FailureState {
  packageId: string;
  code: string;
  failedAt: number;
}

/** Filtre d'un rapport : dépôts lisibles (identifiants) et nombre maximal de lignes. */
export interface RematchListQuery {
  repoIds: readonly string[];
  limit: number;
}

/** États restés sur des paquets qui ne sont plus approuvés. */
export interface RematchStaleStates {
  escalations: string[];
  failures: string[];
}
