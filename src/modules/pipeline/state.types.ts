// Types de la machine à états d'une version de paquet (docs/04 §1). Le code est dans state.ts.

import type { RejectionCause } from '#db/repos/packages.types.js';

export type { PackageState } from '#db/repos/packages.types.js';

/** Événements du pipeline et des décisions humaines ; chacun ne part que de certains états. */
export type PipelineEvent =
  | 'start_validation'
  | 'reject_format'
  | 'start_scanning'
  | 'fail'
  | 'retry'
  | 'malware_found'
  | 'policy_allow'
  | 'policy_review'
  | 'policy_block'
  | 'human_allow'
  | 'human_block'
  | 'lift_block'
  | 'rematch_retire'
  | 'resign_failed'
  | 'delete';

/**
 * Cause d'un rejet, fixée par l'événement qui y mène et enregistrée avec l'état : seuls les blocages de
 * politique ou humains se lèvent (4 yeux). Un malware (SEC-25) ou un format invalide (docs/04 §2.2,
 * ADR-0017) ne se lève jamais.
 */
export type RejectionKind = RejectionCause;
