import type { PipelineEvent, RejectionKind } from './state.types.js';

// Types de la transition d'état en base (docs/04 §1). Le code est dans transition.ts.

export interface TransitionInput {
  packageId: string;
  event: PipelineEvent;
  /** Cause du rejet, exigée pour lever un blocage (`lift_block`). */
  rejection?: RejectionKind;
  /** Acteur d'audit : `system` pour le pipeline, compte ou jeton pour une décision humaine. */
  actor: string;
  ip?: string | null;
  now: number;
  /** Détails d'audit supplémentaires (identifiant de job, règle...) ; `from`, `to` et `event` priment. */
  details?: Record<string, unknown>;
}
