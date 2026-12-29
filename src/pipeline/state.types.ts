// Types de la machine à états d'une version de paquet (docs/04 §1). Le code est dans state.ts.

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
  | 'delete';

/**
 * Cause d'un rejet : seuls les blocages de politique ou humains se lèvent (4 yeux). Un malware ou un
 * format invalide ne se lève jamais (docs/04 §1, SEC-25).
 */
export type RejectionKind = 'format' | 'malware' | 'policy' | 'human';
