import { z } from 'zod';
import type { Db } from '#db/connection.js';
import { findPackageById } from '#db/repos/packages.js';
import type { PackageRecord } from '#db/repos/packages.types.js';
import { listRepositories } from '#db/repos/repositories.js';
import { latestFindings, latestScanSummary, listPendingPackages } from '#db/repos/review.js';
import type { FindingRow, PendingPackageRow } from '#db/repos/review.types.js';
import { getSetting } from '#db/repos/settings.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { PolicyDocument, Severity } from '#domain/policy.types.js';
import { policyForRepository } from '#domain/policy-repository.js';
import { SEVERITIES } from '#domain/policy-values.js';
import { SELF_APPROVAL_SETTING } from '#domain/settings.js';
import type { Logger } from '#log';
import { admitToEntryChannel, entryChannel } from './admission.js';
import { assertApprovalFits } from './channel-budget.js';
import { enqueueIndexCosts } from './index-cost-job.js';
import { currentPolicy } from './policy-store.js';
import { reviewRules } from './policy-summary.js';
import type {
  ReviewDecisionInput,
  ReviewDecisionResult,
  ReviewDeps,
  ReviewItem,
  ReviewQueueOptions,
} from './review.types.js';
import type { PipelineEvent } from './state.types.js';
import { transitionPackage } from './transition.js';
import type { DecisionInput } from './transition.types.js';
import { createWaiver, isValidReason, MIN_REASON_LENGTH } from './waivers.js';

// File de revue et décisions humaines (docs/04 §1 et §4, S7, S8). Une décision passe toujours par la
// transition d'état, qui insère la décision (triggers des 4 yeux et de la justification) et l'audite ; ce
// service ajoute devant elle la vérification applicative des 4 yeux, et dans la même transaction
// l'exception éventuelle et l'entrée dans le canal d'entrée d'un paquet approuvé.

const HOUR_MS = 3600 * 1000;

const formatSummarySchema = z.object({ maintainerScripts: z.array(z.string().max(64)).max(32) });

function parsedSummary<T>(raw: string | undefined, schema: z.ZodType<T>): T | undefined {
  if (raw === undefined) return undefined;
  const result = schema.safeParse(JSON.parse(raw) as unknown);
  return result.success ? result.data : undefined;
}

function severityRank(severity: Severity | null): number {
  if (severity === null) return -1;
  return SEVERITIES.indexOf(severity);
}

function maxSeverity(findings: readonly FindingRow[]): Severity | null {
  let highest: Severity | null = null;
  for (const { severity } of findings) {
    if (severityRank(severity) > severityRank(highest)) highest = severity;
  }
  return highest;
}

function reviewItem(db: Db, policy: PolicyDocument, row: PendingPackageRow, now: number): ReviewItem {
  const findings = latestFindings(db, row.id);
  const reviewHours = policyForRepository(policy, row.repoName).sla.review_hours;
  const slaDueAt = row.updatedAt + reviewHours * HOUR_MS;
  const scripts = parsedSummary(latestScanSummary(db, row.id, 'format'), formatSummarySchema);
  const rules = reviewRules(latestScanSummary(db, row.id, 'policy'));
  return {
    id: row.id,
    repo: row.repoName,
    name: row.name,
    version: row.version,
    arch: row.arch,
    uploadedBy: row.uploadedBy,
    enteredReviewAt: row.updatedAt,
    slaDueAt,
    overdue: slaDueAt <= now,
    maxSeverity: maxSeverity(findings),
    findings,
    rules,
    maintainerScripts: scripts?.maintainerScripts ?? null,
  };
}

/** Plus sévère d'abord, puis le plus ancien dans la file. */
function bySeverityThenAge(left: ReviewItem, right: ReviewItem): number {
  const bySeverity = severityRank(right.maxSeverity) - severityRank(left.maxSeverity);
  if (bySeverity !== 0) return bySeverity;
  return left.enteredReviewAt - right.enteredReviewAt;
}

/** Paquets en attente de revue que l'appelant peut voir, du plus ancien au plus récent par défaut. */
export function reviewQueue(db: Db, options: ReviewQueueOptions): ReviewItem[] {
  const policy = currentPolicy(db);
  const rows = listPendingPackages(db).filter((row) => {
    const isRequested = options.repo === undefined || row.repoName === options.repo;
    return isRequested && options.canSee(row.repoName);
  });
  const items = rows.map((row) => reviewItem(db, policy, row, options.now));
  if (options.sort === 'severity') items.sort(bySeverityThenAge);
  return items;
}

/** Paquets dont la revue a dépassé `sla.review_hours` : journalisés, en attendant les notifications. */
export function reportOverdueReviews(db: Db, logger: Logger, now: number): number {
  const overdue = reviewQueue(db, { now, sort: 'age', canSee: () => true }).filter((item) => item.overdue);
  for (const item of overdue) {
    logger.warn({ event: 'review.sla_exceeded', packageId: item.id, repo: item.repo, dueAt: item.slaDueAt });
  }
  return overdue.length;
}

/** Nom du dépôt d'un paquet, ou undefined s'il n'existe pas (portée de la route de décision). */
export function packageRepository(db: Db, packageId: string): string | undefined {
  const pkg = findPackageById(db, packageId);
  if (pkg === undefined) return undefined;
  return listRepositories(db).find((repo) => repo.id === pkg.repoId)?.name;
}

/** Événement de la décision selon l'état du paquet ; seul un rejet de politique ou humain se lève. */
function eventFor(pkg: PackageRecord, verdict: ReviewDecisionInput['verdict']): PipelineEvent {
  if (pkg.state === 'pending_review') return verdict === 'allow' ? 'human_allow' : 'human_block';
  const isLiftable = pkg.rejection === 'policy' || pkg.rejection === 'human';
  if (pkg.state === 'rejected' && isLiftable && verdict === 'allow') return 'lift_block';
  throw new LockmasterError('REVIEW_NOT_DECIDABLE', 'aucune décision humaine possible dans cet état');
}

/**
 * 4 yeux, vérifiés avant la base (qui les impose aussi par trigger) : le déposant n'approuve pas, et ne joint
 * pas d'exception, quel que soit le verdict (elle lèverait la règle pour ses versions suivantes).
 */
function assertFourEyes(t: Tx, pkg: PackageRecord, event: PipelineEvent, input: ReviewDecisionInput): void {
  const approves = event === 'human_allow' || event === 'lift_block';
  const waives = input.waiver !== undefined;
  if (!(approves || waives) || pkg.uploadedBy !== input.author.accountId) return;
  if (getSetting(t, SELF_APPROVAL_SETTING) === '1') return;
  throw new LockmasterError('REVIEW_FOUR_EYES', 'le déposant ne peut ni approuver, ni lever son blocage, ni exempter');
}

/** Une exception ne motive qu'une acceptation : jointe à un blocage, elle lèverait la règle en silence. */
function assertWaiverAllowed(input: ReviewDecisionInput): void {
  if (input.waiver === undefined || input.verdict === 'allow') return;
  throw new LockmasterError('WAIVER_INVALID', 'exception invalide : jointe à un verdict allow seulement');
}

function decisionOf(event: PipelineEvent, input: ReviewDecisionInput): DecisionInput {
  let verdict: DecisionInput['verdict'] = input.verdict;
  // Une levée de blocage renvoie en revue : la décision qui la motive porte le verdict `review`.
  if (event === 'lift_block') verdict = 'review';
  return { verdict, decidedBy: input.author.accountId, reason: input.reason.trim() };
}

function repositoryOf(t: Tx, pkg: PackageRecord): { id: string; name: string } {
  const repo = listRepositories(t).find((candidate) => candidate.id === pkg.repoId);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
  return repo;
}

/** Hors de la transaction annulée : une nouvelle tentative passera une fois les coûts manquants recalculés. */
function requestIndexCosts(deps: ReviewDeps, { packageId, author, now }: ReviewDecisionInput): void {
  tx(deps.db, (t) => {
    const pkg = findPackageById(t, packageId);
    if (pkg === undefined) return;
    enqueueIndexCosts(t, { id: deps.newId(), repoId: pkg.repoId, now, createdBy: author.accountId });
  });
}

/** Décision humaine sur un paquet en revue ou bloqué ; tout ou rien, dans une transaction. */
export function decidePackage(deps: ReviewDeps, input: ReviewDecisionInput): ReviewDecisionResult {
  if (!isValidReason(input.reason)) {
    throw new LockmasterError('REVIEW_REASON_REQUIRED', `justification de ${MIN_REASON_LENGTH} caractères au moins`);
  }
  try {
    return applyDecision(deps, input);
  } catch (error) {
    if (error instanceof LockmasterError && error.code === 'INDEX_COST_UNKNOWN') requestIndexCosts(deps, input);
    throw error;
  }
}

function applyDecision(deps: ReviewDeps, input: ReviewDecisionInput): ReviewDecisionResult {
  return tx(deps.db, (t) => {
    const pkg = findPackageById(t, input.packageId);
    if (pkg === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
    const event = eventFor(pkg, input.verdict);
    assertFourEyes(t, pkg, event, input);
    assertWaiverAllowed(input);
    const repo = repositoryOf(t, pkg);
    const { author, now } = input;

    let waiverId: string | null = null;
    if (input.waiver !== undefined) {
      const request = {
        vulnId: input.waiver.vulnId,
        packageName: input.waiver.allPackages === true ? null : pkg.name,
        repoName: repo.name,
        reason: input.reason,
        expiresAt: input.waiver.expiresAt,
      };
      waiverId = createWaiver(t, deps, request, author, now).id;
    }
    let channel: string | null = null;
    if (event === 'human_allow') channel = entryChannel(t, repo.id).name;
    const transition = {
      packageId: pkg.id,
      event,
      actor: author.actor,
      ip: author.ip,
      now,
      decision: decisionOf(event, input),
      details: { channel, waiver: waiverId },
    };
    const state = transitionPackage(t, deps, transition);
    if (state === 'approved') {
      const admission = { packageId: pkg.id, repoId: repo.id, repoName: repo.name, by: author.accountId, now };
      admitToEntryChannel(t, deps.newId, admission);
      // Après l'admission : un paquet que le dépôt n'accepte pas l'apprend en premier. Un refus annule tout.
      assertApprovalFits(t, admission);
    }
    return { state, channel, waiverId };
  });
}
