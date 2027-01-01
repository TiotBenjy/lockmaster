import type { PolicyVerdict } from '#domain/policy.types.js';
import type { ReviewRule } from './policy-summary.types.js';

// Types des rapports du re-matching (docs/04 §5). Le code est dans rematch-report.ts.

/** Paquet publié aggravé depuis son approbation. */
export interface RematchEscalationView {
  packageId: string;
  repo: string;
  name: string;
  version: string;
  arch: string;
  /** Verdict de la dernière évaluation. */
  verdict: Extract<PolicyVerdict, 'review' | 'block'>;
  escalatedAt: number;
  /**
   * Couples de niveau revue ou blocage absents de l'évaluation acceptée à l'approbation, regroupés par règle
   * (listes bornées) ; null si l'état enregistré est illisible.
   */
  unaccepted: ReviewRule[] | null;
}

/** Paquet publié que le re-matching ne parvient plus à réévaluer. */
export interface RematchFailureView {
  packageId: string;
  repo: string;
  name: string;
  version: string;
  arch: string;
  /** Code stable du premier échec de la série. */
  code: string;
  failedAt: number;
}

/** Filtre d'un rapport : dépôts lisibles, dépôt demandé, nombre maximal de lignes. */
export interface RematchReportQuery {
  canSee: (repoName: string) => boolean;
  repo?: string;
  limit: number;
}

/** Page d'un rapport : lignes, et s'il en reste au-delà de la limite. */
export interface RematchReport<T> {
  items: T[];
  truncated: boolean;
}
