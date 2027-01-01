import type { PolicyVerdict } from '#domain/policy.types.js';
import type { ReviewRule } from './policy-summary.types.js';

// Types du rapport des aggravations du re-matching (docs/04 §5). Le code est dans rematch-report.ts.

/** Paquet publié dont le verdict s'est aggravé depuis son approbation. */
export interface RematchEscalationView {
  packageId: string;
  repo: string;
  name: string;
  version: string;
  arch: string;
  /** Verdict de politique accepté à l'approbation (null : aucun enregistré). */
  approvedVerdict: PolicyVerdict | null;
  verdict: PolicyVerdict;
  ruleId: string | null;
  escalatedAt: number;
  /** Règles déclenchées à la dernière évaluation ; null si son résumé est illisible. */
  rules: ReviewRule[] | null;
}
