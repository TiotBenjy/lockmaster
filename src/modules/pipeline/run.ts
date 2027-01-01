import { z } from 'zod';
import { insertFindings } from '#db/repos/findings.js';
import { recordIndexCosts } from '#db/repos/index-costs.js';
import { enqueueJob } from '#db/repos/jobs.js';
import { artifactSize, findPackageById } from '#db/repos/packages.js';
import type { PackageRecord } from '#db/repos/packages.types.js';
import { insertPolicyMatches } from '#db/repos/policy-matches.js';
import { listRepositories, type RepositoryRecord } from '#db/repos/repositories.js';
import { insertScanRun } from '#db/repos/scans.js';
import type { NewScanRun, ScannerName } from '#db/repos/scans.types.js';
import { listActiveWaivers } from '#db/repos/waivers.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { IndexCosts } from '#domain/index-budget.types.js';
import type { ParsedPackage } from '#domain/package.js';
import { evaluateRules, evaluationOf } from '#domain/policy.js';
import type { PolicyEvaluation, PolicyVerdict } from '#domain/policy.types.js';
import { policyCouples } from '#domain/policy-couples.js';
import type { PolicyCouple } from '#domain/policy-couples.types.js';
import { CHANNEL_BUDGET_RULE_ID } from '#domain/policy-values.js';
import { FormatError } from '#formats/common/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { admitToEntryChannel } from './admission.js';
import { approvalReview } from './channel-budget.js';
import { packageFacts } from './facts.js';
import { FORMAT_RULES } from './format-rules/registry.js';
import { completeIndexCosts, computeIndexCosts } from './index-cost-job.js';
import { decisionOf, findingRows } from './policy-decision.js';
import { currentPolicy } from './policy-store.js';
import { policySummary } from './policy-summary.js';
import type { PipelineDeps, PipelineOutcome } from './run.types.js';
import type { AnalysisTarget } from './sandbox/types.js';
import { clamavStep, grypeStep } from './scan-steps.js';
import type { ClamavOutcome, GrypeOutcome } from './scan-steps.types.js';
import type { PipelineEvent } from './state.types.js';
import { transitionPackage } from './transition.js';
import type { TransitionInput } from './transition.types.js';

// Orchestration du pipeline de sécurité (docs/04 §1 et §2) : un job persistant par paquet, reprenable après
// un redémarrage. validation -> antivirus de chaque flux (SEC-01) -> analyse CVE -> politique -> décision.
// Chaque étape conclue écrit ses `scan_run` et sa transition (audit compris) dans une même transaction.
// Une panne, un délai ou une limite d'analyseur mène à `error` (fail closed) et le job est rejoué par la file
// avec un délai croissant : la reprise repart toujours de la validation. Un malware ou un format invalide
// mène à un rejet qui ne se lève jamais.

export const PIPELINE_JOB_KIND = 'pipeline.run';
const ACTOR = 'system';
export const payloadSchema = z.strictObject({ packageId: z.string().min(1).max(64) });

/** États d'où le pipeline (re)part ; un paquet décidé ou supprimé n'est plus analysé. */
const RUNNABLE = new Set<PackageRecord['state']>(['received', 'error', 'validating', 'scanning']);

const POLICY_EVENTS: Readonly<Record<PolicyVerdict, PipelineEvent>> = {
  allow: 'policy_allow',
  warn: 'policy_allow',
  review: 'policy_review',
  block: 'policy_block',
};

/** Montrée au relecteur avec les règles de la politique. */
const BUDGET_RULE = { ruleId: CHANNEL_BUDGET_RULE_ID, vulnIds: [] };

export interface PipelineRequest {
  readonly id: string;
  readonly packageId: string;
  readonly now: number;
  readonly createdBy: string | null;
}

/** Met le pipeline d'un paquet en file ; un seul job attend par paquet. */
export function enqueuePipeline(t: Tx, request: PipelineRequest): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: PIPELINE_JOB_KIND,
    payload: { packageId: request.packageId },
    dedupeKey: `pipeline:${request.packageId}`,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
}

export function pipelineJobHandler(deps: PipelineDeps): JobHandler {
  return async (job, signal) => {
    const { packageId } = payloadSchema.parse(job.payload);
    try {
      await runPipeline(deps, packageId, signal, job.id);
    } catch (error) {
      // Le paquet est déjà en `error` ; rejouer ne changerait rien : seule une demande de réanalyse le relance.
      if (isPermanentFailure(error)) return;
      throw error;
    }
  };
}

/**
 * Échecs qui se reproduiraient à l'identique : analyse hostile (bombe, boucle, mémoire), limite de
 * décompression ou de clamd, distribution inconnue, paquet que le signataire refuserait ou qui vise trop de noms.
 * Les autres (scanner indisponible, délai, base absente ou trop vieille) sont rejoués par la file avec un délai
 * croissant.
 */
const PERMANENT_CODES = new Set([
  'ANALYSIS_TIMEOUT',
  'ANALYSIS_CRASHED',
  'ANALYSIS_FAILED',
  'BLOB_CORRUPT',
  'CLAMAV_LIMITS_EXCEEDED',
  'CLAMAV_STREAM_TOO_LARGE',
  'GRYPE_DISTRO_UNKNOWN',
  'GRYPE_DISTRO_MISMATCH',
  'GRYPE_OUTPUT_TOO_LARGE',
  'PKG_CLAIM_NOT_ALLOWED',
  'PKG_NOT_SIGNABLE',
  'PKG_TOO_MANY_RELATIONS',
]);

export function isPermanentFailure(error: unknown): boolean {
  if (error instanceof FormatError) return true;
  return error instanceof LockmasterError && PERMANENT_CODES.has(error.code);
}

/** Issue d'une étape, décidée dans la transaction qui l'écrit. */
type PipelineSettlement = Pick<TransitionInput, 'event' | 'decision'>;

/** Un passage d'un paquet : ses analyses en cours et ce qu'il faut écrire à la transition qui le conclut. */
class PipelineRun {
  readonly #deps: PipelineDeps;
  readonly #packageId: string;
  readonly #details: Record<string, unknown>;
  readonly #signal: AbortSignal | undefined;
  /** Analyses réussies, écrites avec la transition qui conclut le passage. */
  readonly #runs: NewScanRun[] = [];

  constructor(deps: PipelineDeps, packageId: string, signal: AbortSignal | undefined, jobId: string | undefined) {
    this.#deps = deps;
    this.#packageId = packageId;
    this.#signal = signal;
    this.#details = jobId === undefined ? {} : { job: jobId };
  }

  now(): number {
    return this.#deps.clock.now().getTime();
  }

  get options(): { signal?: AbortSignal } {
    return this.#signal === undefined ? {} : { signal: this.#signal };
  }

  scanRun(scanner: ScannerName, startedAt: number, fields: Partial<NewScanRun>): NewScanRun {
    return {
      id: this.#deps.newId(),
      packageId: this.#packageId,
      scanner,
      scannerVersion: null,
      dbVersion: null,
      status: 'pass',
      summary: {},
      startedAt,
      finishedAt: this.now(),
      ...fields,
    };
  }

  keep(run: NewScanRun): void {
    this.#runs.push(run);
  }

  conclude(event: PipelineEvent, runs: readonly NewScanRun[]): void {
    this.settle((t) => {
      for (const run of runs) insertScanRun(t, run);
      return { event };
    });
  }

  /** Écrit les analyses gardées, ce qu'écrit `decide`, puis la transition, dans une seule transaction. */
  settle(decide: (t: Tx) => PipelineSettlement): void {
    const { db, recorder, newId } = this.#deps;
    const kept = this.#runs.splice(0);
    tx(db, (t) => {
      for (const run of kept) insertScanRun(t, run);
      const settlement = decide(t);
      const context = { packageId: this.#packageId, actor: ACTOR, now: this.now(), details: this.#details };
      transitionPackage(t, { recorder, newId }, { ...context, ...settlement });
    });
  }

  /** Échec d'un analyseur : état `error`, puis l'erreur remonte pour que la file rejoue le job. */
  fail(scanner: ScannerName, startedAt: number, error: unknown): never {
    // Arrêt du processus : le paquet reste dans son état, repris au démarrage suivant.
    if (this.#signal?.aborted) throw error;
    const code = error instanceof LockmasterError || error instanceof FormatError ? error.code : 'PIPELINE_FAILED';
    const status = code.endsWith('_TIMEOUT') ? 'timeout' : 'error';
    this.conclude('fail', [this.scanRun(scanner, startedAt, { status, summary: { code } })]);
    this.#deps.logger.warn({ event: 'pipeline.failed', packageId: this.#packageId, scanner, code });
    throw error;
  }

  /** received -> validating, ou reprise : error -> validating ; un passage interrompu passe d'abord par error. */
  start(current: PackageRecord): void {
    const { db, recorder, newId } = this.#deps;
    tx(db, (t) => {
      const base = { packageId: this.#packageId, actor: ACTOR, now: this.now(), details: this.#details };
      let state = current.state;
      if (state === 'validating' || state === 'scanning') {
        transitionPackage(
          t,
          { recorder, newId },
          { ...base, event: 'fail', details: { ...base.details, resumed: true } },
        );
        state = 'error';
      }
      const event = state === 'received' ? 'start_validation' : 'retry';
      transitionPackage(t, { recorder, newId }, { ...base, event });
    });
  }
}

function repositoryOf(deps: PipelineDeps, repoId: string): RepositoryRecord {
  const repo = listRepositories(deps.db).find((candidate) => candidate.id === repoId);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt du paquet introuvable');
  return repo;
}

function targetOf(deps: PipelineDeps, repo: RepositoryRecord, current: PackageRecord): AnalysisTarget {
  const size = artifactSize(deps.db, current.artifact);
  if (size === undefined) throw new LockmasterError('BLOB_NOT_FOUND', 'contenu du paquet non enregistré');
  return { format: repo.format, path: deps.blobs.filePath(current.artifact), size, limits: deps.formatLimits };
}

/** Relit le paquet stocké : le contenu doit être exactement celui enregistré à la réception. */
async function validate(
  deps: PipelineDeps,
  run: PipelineRun,
  target: AnalysisTarget,
  current: PackageRecord,
): Promise<ParsedPackage | PipelineOutcome> {
  const startedAt = run.now();
  try {
    const parsed = await deps.analyzer.parse(target, run.options);
    if (parsed.digests.sha256 !== current.artifact) {
      throw new LockmasterError('BLOB_CORRUPT', 'contenu stocké différent du contenu enregistré');
    }
    const summary = { format: parsed.format, maintainerScripts: parsed.maintainerScripts };
    run.conclude('start_scanning', [run.scanRun('format', startedAt, { summary })]);
    return parsed;
  } catch (error) {
    if (!(error instanceof FormatError)) return run.fail('format', startedAt, error);
    const failed = run.scanRun('format', startedAt, { status: 'fail', summary: { code: error.code } });
    run.conclude('reject_format', [failed]);
    return { status: 'rejected', cause: 'format' };
  }
}

async function scanMalware(
  deps: PipelineDeps,
  run: PipelineRun,
  target: AnalysisTarget,
): Promise<{ outcome: ClamavOutcome; startedAt: number }> {
  const startedAt = run.now();
  try {
    return { outcome: await clamavStep(deps, target, run.options.signal), startedAt };
  } catch (error) {
    return run.fail('clamav', startedAt, error);
  }
}

async function scanVulnerabilities(
  deps: PipelineDeps,
  run: PipelineRun,
  parsed: ParsedPackage,
  repo: RepositoryRecord,
): Promise<GrypeOutcome & { runId: string }> {
  const startedAt = run.now();
  try {
    const outcome = await grypeStep(deps, parsed, repo.distro, run.options.signal);
    const { report } = outcome;
    const dbVersion = `${report.database.schemaVersion}@${report.database.builtAt.toISOString()}`;
    const summary = { findings: report.findings.length, distroEndOfLife: report.distroEndOfLife };
    const scan = run.scanRun('grype', startedAt, { scannerVersion: report.scannerVersion, dbVersion, summary });
    run.keep(scan);
    return { ...outcome, runId: scan.id };
  } catch (error) {
    return run.fail('grype', startedAt, error);
  }
}

export async function runPipeline(
  deps: PipelineDeps,
  packageId: string,
  signal?: AbortSignal,
  jobId?: string,
): Promise<PipelineOutcome> {
  const current = findPackageById(deps.db, packageId);
  if (current === undefined) return { status: 'skipped', state: 'absent' };
  if (!RUNNABLE.has(current.state)) return { status: 'skipped', state: current.state };
  const repo = repositoryOf(deps, current.repoId);
  const run = new PipelineRun(deps, packageId, signal, jobId);
  run.start(current);

  const target = targetOf(deps, repo, current);
  const parsed = await validate(deps, run, target, current);
  if ('status' in parsed) return parsed;

  const { outcome: clamav, startedAt: clamavStarted } = await scanMalware(deps, run, target);
  const streams = clamav.streams;
  const clamavRun = (status: 'pass' | 'fail') =>
    run.scanRun('clamav', clamavStarted, { status, dbVersion: clamav.signatureVersion, summary: { streams } });
  if (clamav.kind === 'malware') {
    run.conclude('malware_found', [clamavRun('fail')]);
    return { status: 'rejected', cause: 'malware' };
  }
  run.keep(clamavRun('pass'));

  const grype = await scanVulnerabilities(deps, run, parsed, repo);
  const policyStarted = run.now();
  let evaluation: PolicyEvaluation;
  let couples: PolicyCouple[];
  let costs: IndexCosts;
  try {
    // L'admission le revérifie, mais trop tard pour conclure : le paquet resterait en `scanning`.
    FORMAT_RULES[repo.format].assertSignable?.(repo, parsed);
    costs = await computeIndexCosts(repo, parsed, clamav.inventory, signal);
    await completeIndexCosts(deps, repo, signal);
    const distroEndOfLife = grype.report.distroEndOfLife;
    const facts = packageFacts(deps.db, { id: packageId, repo, parsed, inventory: clamav.inventory, distroEndOfLife });
    const findings = grype.findings.map((finding) => finding.policy);
    const waivers = listActiveWaivers(deps.db, policyStarted);
    const matches = evaluateRules(currentPolicy(deps.db), findings, facts, waivers, policyStarted);
    evaluation = evaluationOf(matches);
    // Couples relus par le re-matching : ceux de l'évaluation acceptée à l'approbation (docs/04 §5).
    couples = policyCouples(matches, facts);
  } catch (error) {
    return run.fail('policy', policyStarted, error);
  }
  const conclusion = { packageId, repo, evaluation, couples, costs, grype, grypeRunId: grype.runId, policyStarted };
  return concludePolicy(deps, run, conclusion);
}

interface PolicyConclusion {
  readonly packageId: string;
  readonly repo: RepositoryRecord;
  readonly evaluation: PolicyEvaluation;
  readonly couples: readonly PolicyCouple[];
  readonly costs: IndexCosts;
  readonly grype: GrypeOutcome;
  readonly grypeRunId: string;
  readonly policyStarted: number;
}

function concludePolicy(deps: PipelineDeps, run: PipelineRun, conclusion: PolicyConclusion): PipelineOutcome {
  const { repo, grype, packageId } = conclusion;
  const now = run.now();
  const admission = { packageId, repoId: repo.id, repoName: repo.name, by: null, now };
  let channel: string | null = null;
  let verdict = conclusion.evaluation.verdict;
  let decision = decisionOf(conclusion.evaluation);
  run.settle((t) => {
    recordIndexCosts(t, packageId, conclusion.costs);
    let { evaluation } = conclusion;
    const budgetReview = POLICY_EVENTS[evaluation.verdict] === 'policy_allow' ? approvalReview(t, admission) : null;
    if (budgetReview !== null) {
      evaluation = { verdict: 'review', triggered: [BUDGET_RULE, ...evaluation.triggered] };
      decision = budgetReview;
    }
    verdict = evaluation.verdict;
    const policyRun = run.scanRun('policy', conclusion.policyStarted, { summary: policySummary(evaluation) });
    insertScanRun(t, policyRun);
    const context = { scanRunId: conclusion.grypeRunId, packageId, firstSeen: () => now };
    insertFindings(t, findingRows(grype.findings, context));
    insertPolicyMatches(t, policyRun.id, conclusion.couples);
    const event = POLICY_EVENTS[verdict];
    if (event === 'policy_allow') channel = admitToEntryChannel(t, deps.newId, admission);
    return { event, decision };
  });
  deps.logger.info({ event: 'pipeline.decided', packageId, verdict, rule: decision.ruleId });
  if (channel !== null) {
    deps.notifyJobs();
    return { status: 'approved', channel };
  }
  if (verdict === 'review') return { status: 'pending_review' };
  return { status: 'rejected', cause: 'policy' };
}
