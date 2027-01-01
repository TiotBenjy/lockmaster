import type { TriggeredRule } from '#domain/policy.types.js';

// Résumé de l'évaluation de la politique enregistré dans le scan_run `policy` et relu par la file de revue.
// Le code est dans policy-summary.ts.

/** Règle déclenchée telle que la revue la montre : vulnérabilités listées bornées, total exact. */
export interface ReviewRule extends TriggeredRule {
  /** Nombre de vulnérabilités en cause, au-delà de celles listées dans `vulnIds`. */
  readonly vulnCount: number;
}
