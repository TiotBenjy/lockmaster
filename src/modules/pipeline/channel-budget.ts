import { findIndexCosts } from '#db/repos/index-costs.js';
import { findPackageById } from '#db/repos/packages.js';
import { findRepositoryById } from '#db/repos/repositories.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { CHANNEL_BUDGET_RULE_ID } from '#domain/policy-values.js';
import { entryChannel } from './admission.js';
import type { AdmissionInput } from './admission.types.js';
import { ChannelCostUsage } from './channel-cost-usage.js';
import { assertWithinBudgets } from './index-budget.js';
import type { CountedPackages } from './index-budget.types.js';
import { needsResignature } from './resign-request.js';
import type { DecisionInput } from './transition.types.js';

// Budgets du canal d'entrée (docs/04 §3.1), à contrôler dans la transaction qui y fait entrer le paquet : lus avant
// elle, les totaux laisseraient deux entrées passer ensemble.

export type EntryCandidate = Pick<AdmissionInput, 'packageId' | 'repoId'>;

/** Lève CHANNEL_BUDGET_EXCEEDED, ou INDEX_COST_UNKNOWN si un coût du paquet ou du canal n'est pas enregistré. */
function assertEntryFits(t: Tx, { packageId, repoId }: EntryCandidate, counted: CountedPackages): void {
  const repo = findRepositoryById(t, repoId);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
  const pkg = findPackageById(t, packageId);
  if (pkg === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const { id, name } = entryChannel(t, repoId);
  const candidate = { packageId, name: pkg.name, arch: pkg.arch, costs: findIndexCosts(t, packageId) };
  assertWithinBudgets(new ChannelCostUsage(t, counted), { id, name, repo }, candidate);
}

const reviewDecision = (reason: string): DecisionInput => ({
  verdict: 'review',
  ruleId: CHANNEL_BUDGET_RULE_ID,
  reason,
});

/** Mise en revue d'un paquet qui ferait déborder son canal, ou null s'il y tient. Un coût inconnu reste une erreur. */
export function overrunReview(t: Tx, candidate: EntryCandidate, counted: CountedPackages): DecisionInput | null {
  try {
    assertEntryFits(t, candidate, counted);
    return null;
  } catch (error) {
    const isOverrun = error instanceof LockmasterError && error.code === 'CHANNEL_BUDGET_EXCEEDED';
    if (isOverrun) return reviewDecision(error.message);
    throw error;
  }
}

/**
 * Approbation humaine. Un RPM à re-signer passe même si un coût est inconnu : il n'entre qu'à la fin de sa
 * re-signature, qui calcule d'abord les coûts manquants et contrôle alors le budget.
 */
export function assertApprovalFits(t: Tx, admission: AdmissionInput): void {
  try {
    assertEntryFits(t, admission, 'listed-and-awaiting');
  } catch (error) {
    const isUnknown = error instanceof LockmasterError && error.code === 'INDEX_COST_UNKNOWN';
    if (isUnknown && needsResignature(t, admission)) return;
    throw error;
  }
}

/** Comme overrunReview pour l'approbation par la politique,où un coût resté inconnu malgré son recalcul mène aussi en revue. */
export function approvalReview(t: Tx, candidate: EntryCandidate): DecisionInput | null {
  try {
    return overrunReview(t, candidate, 'listed-and-awaiting');
  } catch (error) {
    const isUnknown = error instanceof LockmasterError && error.code === 'INDEX_COST_UNKNOWN';
    if (isUnknown) return reviewDecision(error.message);
    throw error;
  }
}
