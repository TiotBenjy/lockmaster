import type { DecisionTable, PackageVersionTable, RepositoryTable } from '../schema.js';

// Types des lectures du re-matching quotidien (docs/04 §5). Le code est dans rematch.ts.

/** Paquet approuvé à réanalyser : de quoi régénérer son SBOM, sans relire le binaire. */
export interface RematchCandidate {
  id: string;
  repoId: string;
  repoName: string;
  format: RepositoryTable['format'];
  /** Identifiant de distribution du dépôt (SBOM). */
  distro: string;
  name: string;
  version: string;
  arch: string;
  sourceName: PackageVersionTable['source_name'];
  sourceVersion: PackageVersionTable['source_version'];
}

/** Verdicts de politique d'un paquet, pour juger une aggravation. */
export interface PolicyVerdicts {
  /** Dernier verdict de politique enregistré (null : aucun). */
  latest: DecisionTable['verdict'] | null;
  /**
   * Dernier verdict de politique enregistré au plus tard à l'entrée dans l'état courant (`updated_at`) : celui
   * de l'admission par la politique, ou celui qu'un humain a accepté en approuvant. null : aucun.
   */
  approved: DecisionTable['verdict'] | null;
}

/** Paquet approuvé dont le dernier verdict de politique le retiendrait : candidat au rapport d'aggravations. */
export interface EscalatedRow {
  packageId: string;
  repoName: string;
  name: string;
  version: string;
  arch: string;
  verdict: DecisionTable['verdict'];
  ruleId: string | null;
  decidedAt: number;
  approvedVerdict: DecisionTable['verdict'] | null;
}
