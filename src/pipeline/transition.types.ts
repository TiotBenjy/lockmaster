import type { AuditRecorder } from '#audit/types.js';
import type { Verdict } from '#db/repos/decisions.types.js';
import type { IdGenerator } from '#domain/id.js';
import type { PipelineEvent } from './state.types.js';

// Types de la transition d'état en base (docs/04 §1). Le code est dans transition.ts.

export interface TransitionDeps {
  recorder: AuditRecorder;
  newId: IdGenerator;
}

/** Décision qui motive un événement de verdict ; insérée par la transition, dans sa transaction. */
export interface DecisionInput {
  verdict: Verdict;
  /** Règle déclenchante (décision de politique). */
  ruleId?: string | null;
  /** Compte qui décide (décision humaine) : comparé au déposant par le trigger des 4 yeux. */
  decidedBy?: string;
  reason: string;
}

export interface TransitionInput {
  packageId: string;
  event: PipelineEvent;
  /** Acteur d'audit : `system` pour le pipeline, compte ou jeton pour une décision humaine. */
  actor: string;
  ip?: string | null;
  now: number;
  /** Obligatoire pour les verdicts : politique, décision humaine, levée de blocage, retrait. */
  decision?: DecisionInput;
  /** Détails d'audit supplémentaires (identifiant de job...) ; ceux de la transition priment. */
  details?: Record<string, unknown>;
}
