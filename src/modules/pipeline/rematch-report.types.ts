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
  verdict: PolicyVerdict;
  escalatedAt: number;
  /** Couples de niveau revue ou blocage absents de l'évaluation acceptée à l'approbation (listes bornées). */
  unaccepted: ReviewRule[];
  /** Règles déclenchées à la dernière évaluation ; null si son résumé est illisible. */
  rules: ReviewRule[] | null;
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
