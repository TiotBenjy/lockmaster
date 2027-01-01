import type { PackageState, PipelineEvent, RejectionKind } from './state.types.js';

// Machine à états unique d'une version de paquet (docs/04 §1, docs/02 §1, piège S1) : table pure, sans
// I/O. Toute transition passe par `nextState` ; ce qui n'est pas dans la table est refusé.
//
// La reprise après une erreur repart de la validation (`error -> validating`), jamais directement de
// l'analyse : une erreur survenue pendant la validation ne peut pas faire sauter une étape.

interface Transition {
  readonly from: readonly PackageState[];
  readonly to: PackageState;
}

const TRANSITIONS: Readonly<Record<PipelineEvent, Transition>> = {
  start_validation: { from: ['received'], to: 'validating' },
  retry: { from: ['error'], to: 'validating' },
  reject_format: { from: ['validating'], to: 'rejected' },
  start_scanning: { from: ['validating'], to: 'scanning' },
  fail: { from: ['validating', 'scanning'], to: 'error' },
  // Un malware détecté après coup (nouvelle signature) mène aussi au rejet définitif, jamais à la revue
  // (docs/04 §5) ; le retrait des cibles incombe à l'appelant.
  malware_found: { from: ['scanning', 'pending_review', 'approved'], to: 'rejected' },
  policy_allow: { from: ['scanning'], to: 'approved' },
  policy_review: { from: ['scanning'], to: 'pending_review' },
  policy_block: { from: ['scanning'], to: 'rejected' },
  human_allow: { from: ['pending_review'], to: 'approved' },
  human_block: { from: ['pending_review'], to: 'rejected' },
  lift_block: { from: ['rejected'], to: 'pending_review' },
  rematch_retire: { from: ['approved'], to: 'pending_review' },
  // Re-signature impossible d'un RPM approuvé, encore hors de tout canal (docs/04 §2.5) : fail closed.
  resign_failed: { from: ['approved'], to: 'error' },
  delete: { from: ['approved', 'rejected', 'pending_review', 'error'], to: 'deleted' },
};

export const PIPELINE_EVENTS = Object.keys(TRANSITIONS) as readonly PipelineEvent[];

/** Seul un blocage de politique ou une décision humaine de blocage se lève. */
function isLiftable(rejection: RejectionKind | undefined): boolean {
  return rejection === 'policy' || rejection === 'human';
}

/** État atteint par `event` depuis `from`, ou null si la transition est interdite. */
export function nextState(from: PackageState, event: PipelineEvent, rejection?: RejectionKind): PackageState | null {
  const transition = TRANSITIONS[event];
  if (!transition.from.includes(from)) return null;
  if (event === 'lift_block' && !isLiftable(rejection)) return null;
  return transition.to;
}

export function canTransition(from: PackageState, event: PipelineEvent, rejection?: RejectionKind): boolean {
  return nextState(from, event, rejection) !== null;
}
