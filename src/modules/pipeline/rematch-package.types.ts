import type { RematchCandidate } from '#db/repos/rematch.types.js';
import type { PolicyDocument, PolicyEvaluation, PolicyVerdict } from '#domain/policy.types.js';
import type { PolicyCouple } from '#domain/policy-couples.types.js';
import type { GrypeOutcome } from './scan-steps.types.js';

// Types du re-matching d'un paquet (docs/04 §5). Le code est dans rematch-evaluation.ts (analyse et
// évaluation, hors transaction) et rematch-package.ts (écritures et décision, dans la transaction).

/** Évaluation d'un paquet approuvé, faite hors transaction. */
export interface RematchEvaluation {
  readonly candidate: RematchCandidate;
  readonly policy: PolicyDocument;
  readonly grype: GrypeOutcome;
  readonly evaluation: PolicyEvaluation;
  /** Couples de niveau revue ou blocage de la nouvelle évaluation, au complet. */
  readonly couples: readonly PolicyCouple[];
  /** Ceux que l'évaluation acceptée à l'approbation ne couvre pas. */
  readonly unaccepted: readonly PolicyCouple[];
  readonly startedAt: number;
  readonly now: number;
}

/** Ce que la transaction relit avant de décider. */
export interface RematchRecorded {
  readonly latestVerdict: PolicyVerdict | null;
  /** Scan_run `policy` de l'évaluation précédente (undefined : aucune). */
  readonly latestRun: { readonly id: string; readonly summary: string } | undefined;
  /** Ses couples (null : aucune évaluation précédente). */
  readonly latestCouples: readonly PolicyCouple[] | null;
}

/** Conditions d'un passage pour ce paquet. */
export interface RematchPackageOptions {
  /** Série d'échecs ouverte, qu'un passage réussi ferme. */
  readonly isFailing: boolean;
  /** Retraits automatiques au plus sur la fenêtre REMATCH_RETIREMENT_WINDOW_MS. */
  readonly maxRetirements: number;
}
