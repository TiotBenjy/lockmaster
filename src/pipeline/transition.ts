import { insertDecision } from '#db/repos/decisions.js';
import type { DecisionSource, Verdict } from '#db/repos/decisions.types.js';
import { findPackageById, updatePackageState } from '#db/repos/packages.js';
import type { PackageRecord } from '#db/repos/packages.types.js';
import { passedScannersSince } from '#db/repos/scans.js';
import type { ScannerName } from '#db/repos/scans.types.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { nextState } from './state.js';
import type { PackageState, PipelineEvent, RejectionKind } from './state.types.js';
import type { DecisionInput, TransitionDeps, TransitionInput } from './transition.types.js';

// Seule voie de changement d'état d'un paquet (docs/04 §1, S1, S7, S8). Dans la transaction de l'appelant :
// l'état et la cause d'un rejet sont relus, la table pure décide, la décision qui motive un verdict est
// insérée par la transition elle-même (les triggers des 4 yeux et de 0003_package_state s'appliquent donc
// toujours), un verdict de politique exige les trois analyses réussies de la validation en cours, puis
// l'entrée d'audit `pkg.state` et la mise à jour conditionnelle sont écrites. Une erreur doit remonter
// hors de la transaction pour l'annuler en entier (invariant 9).

interface DecisionRule {
  readonly source: DecisionSource;
  readonly verdicts: readonly Verdict[];
}

/** Événements de verdict : source et verdicts admis de la décision qui les motive. */
const DECISION_RULES: Partial<Record<PipelineEvent, DecisionRule>> = {
  policy_allow: { source: 'policy', verdicts: ['allow', 'warn'] },
  policy_review: { source: 'policy', verdicts: ['review'] },
  policy_block: { source: 'policy', verdicts: ['block'] },
  human_allow: { source: 'human', verdicts: ['allow', 'warn'] },
  human_block: { source: 'human', verdicts: ['block'] },
  lift_block: { source: 'human', verdicts: ['review'] },
  rematch_retire: { source: 'policy', verdicts: ['review', 'block'] },
};

/** La cause d'un rejet vient de l'événement qui y mène, jamais de l'appelant. */
const REJECTION_CAUSES: Partial<Record<PipelineEvent, RejectionKind>> = {
  reject_format: 'format',
  malware_found: 'malware',
  policy_block: 'policy',
  human_block: 'human',
};

/** Un verdict de politique ne se rend qu'après validation, antivirus et analyse CVE (invariant 1). */
const POLICY_EVENTS = new Set<PipelineEvent>(['policy_allow', 'policy_review', 'policy_block']);
const REQUIRED_SCANNERS: readonly ScannerName[] = ['format', 'clamav', 'grype'];

function conflict(reason: string): LockmasterError {
  return new LockmasterError('PKG_STATE_CONFLICT', `transition d état interdite : ${reason}`);
}

function checkDecision(event: PipelineEvent, decision: DecisionInput | undefined): DecisionSource | null {
  const rule = DECISION_RULES[event];
  if (rule === undefined) {
    if (decision !== undefined) throw conflict('décision inattendue pour cet événement');
    return null;
  }
  if (decision === undefined || !rule.verdicts.includes(decision.verdict))
    throw conflict('décision absente ou incohérente');
  const isHuman = rule.source === 'human';
  if (isHuman !== (decision.decidedBy !== undefined)) throw conflict('auteur de la décision incohérent');
  return rule.source;
}

function checkScans(t: Tx, current: PackageRecord, event: PipelineEvent): void {
  if (!POLICY_EVENTS.has(event)) return;
  if (current.validationStartedAt === null) throw conflict('validation jamais commencée');
  const passed = passedScannersSince(t, current.id, current.validationStartedAt);
  if (!REQUIRED_SCANNERS.every((scanner) => passed.has(scanner))) throw conflict('analyses incomplètes');
}

function rejectionAfter(current: PackageRecord, event: PipelineEvent, to: PackageState): RejectionKind | null {
  if (to === 'rejected') return REJECTION_CAUSES[event] ?? null;
  if (to === 'deleted') return current.rejection;
  return null;
}

/** Erreurs des triggers de la table decision traduites en codes stables. */
function decisionRefused(error: unknown): LockmasterError | undefined {
  const message = error instanceof Error ? error.message : '';
  if (message.includes('four-eyes'))
    return new LockmasterError('REVIEW_FOUR_EYES', 'le déposant ne peut pas approuver');
  if (message.includes('human decision requires')) {
    return new LockmasterError('REVIEW_REASON_REQUIRED', 'justification de 20 caractères au moins obligatoire');
  }
  return undefined;
}

function insertMotivatingDecision(
  t: Tx,
  deps: TransitionDeps,
  input: TransitionInput,
  source: DecisionSource,
  decision: DecisionInput,
): void {
  try {
    insertDecision(t, {
      id: deps.newId(),
      packageId: input.packageId,
      verdict: decision.verdict,
      source,
      ruleId: decision.ruleId ?? null,
      actor: decision.decidedBy ?? null,
      reason: decision.reason,
      now: input.now,
    });
  } catch (error) {
    throw decisionRefused(error) ?? error;
  }
}

export function transitionPackage(t: Tx, deps: TransitionDeps, input: TransitionInput): PackageState {
  const current = findPackageById(t, input.packageId);
  if (current === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const to = nextState(current.state, input.event, current.rejection ?? undefined);
  if (to === null) throw conflict(`${input.event} depuis ${current.state}`);
  const source = checkDecision(input.event, input.decision);
  checkScans(t, current, input.event);
  const rejection = rejectionAfter(current, input.event, to);
  let validationStartedAt = current.validationStartedAt;
  if (to === 'validating') validationStartedAt = input.now;

  deps.recorder.record(t, {
    at: input.now,
    actor: input.actor,
    ip: input.ip ?? null,
    action: 'pkg.state',
    target: input.packageId,
    details: {
      ...input.details,
      from: current.state,
      to,
      event: input.event,
      rejection,
      verdict: input.decision?.verdict ?? null,
      rule: input.decision?.ruleId ?? null,
    },
  });
  if (source !== null && input.decision !== undefined) insertMotivatingDecision(t, deps, input, source, input.decision);
  const change = { id: input.packageId, from: current.state, to, rejection, validationStartedAt, now: input.now };
  if (!updatePackageState(t, change)) throw conflict('état modifié pendant la transition');
  return to;
}
