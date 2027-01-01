import { enqueueJob } from '#db/repos/jobs.js';
import { listRematchCandidates, openRematchFailures, REMATCH_FAILED_ACTION } from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { Clock } from '#domain/ports.js';
import { FormatError } from '#formats/common/errors.js';
import type { JobHandler } from '#jobs/types.js';
import type { RematchDeps, RematchFailure, RematchPackageOutcome, RematchSummary } from './rematch.types.js';
import { rematchPackage } from './rematch-package.js';

// Job `cve.rematch` (docs/04 §5) : chaque paquet approuvé est réanalysé à son tour (rematch-package.ts). Il suit
// la mise à jour des bases : mis en file par un `grype.db_update` réussi, ou, sans mise à jour en ligne de la
// base Grype, à la fin de `feeds.refresh`. Son exécuteur ne traite que lui, et l'analyseur est partagé avec le
// pipeline (une analyse Grype à la fois) : il ne retarde ni publication ni retrait. L'échec d'un paquet est
// journalisé, compté et audité dans le bilan, sans arrêter les autres ni changer l'état du paquet ; le job reste
// rejouable (un passage sans changement n'écrit rien).
//
// Un paquet qui échoue à chaque passage n'est plus réévalué : une aggravation pourrait s'y cacher. Le premier
// échec d'une série est donc audité pour ce paquet (`pkg.rematch_failed`) et signalé à l'observateur, et le
// paquet reste listé (listRematchFailures) jusqu'au passage réussi qui ferme la série. Une panne de
// l'environnement (analyseur ou base absents) qu'aucun paquet n'a franchie n'ouvre pas de série par paquet :
// le bilan `cve.rematch` la signale déjà.

export const REMATCH_JOB_KIND = 'cve.rematch';
const ACTOR = 'system';
/** Paquets en échec listés dans le bilan audité (le nombre total est toujours exact). */
const MAX_LISTED_FAILURES = 20;
/** Échecs qui tiennent à l'environnement de l'analyseur, et non au paquet analysé. */
const ENVIRONMENT_CODES: ReadonlySet<string> = new Set([
  'GRYPE_UNAVAILABLE',
  'GRYPE_TIMEOUT',
  'GRYPE_CONFIG_INVALID',
  'GRYPE_DB_MISSING',
  'GRYPE_DB_STALE',
  'GRYPE_DB_INVALID',
  'GRYPE_DB_LAYOUT_INVALID',
  'GRYPE_DB_STATE_INVALID',
  'GRYPE_DB_ROLLBACK',
]);

/** Met le job en file ; un seul attend à la fois (clé de déduplication). */
export function enqueueRematch(t: Tx, request: { id: string; now: number; createdBy: string | null }): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: REMATCH_JOB_KIND,
    payload: {},
    dedupeKey: REMATCH_JOB_KIND,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
}

export interface RematchScheduleOptions {
  readonly db: RematchDeps['db'];
  readonly clock: Clock;
  readonly newId: () => string;
  /** Réveille l'exécuteur du job. */
  readonly notify: () => void;
}

/** Mise en file pour les jobs qui le précèdent (grype.db_update, feeds.refresh). */
export function createRematchSchedule(options: RematchScheduleOptions): { enqueue(): void } {
  return {
    enqueue() {
      const request = { id: options.newId(), now: options.clock.now().getTime(), createdBy: null };
      const queued = tx(options.db, (t) => enqueueRematch(t, request));
      if (queued) options.notify();
    },
  };
}

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError || error instanceof FormatError) return error.code;
  return 'REMATCH_FAILED';
}

function emptySummary(): RematchSummary {
  return { checked: 0, changed: 0, escalated: 0, retired: 0, skipped: 0, failed: 0, failures: [] };
}

function count(summary: RematchSummary, outcome: RematchPackageOutcome): void {
  if (outcome.status === 'skipped') {
    summary.skipped++;
    return;
  }
  summary.checked++;
  if (outcome.status === 'changed') summary.changed++;
  if (outcome.status !== 'escalated') return;
  summary.escalated++;
  if (outcome.escalation.action === 'retire') summary.retired++;
}

function reportEscalation(deps: RematchDeps, outcome: RematchPackageOutcome): void {
  if (outcome.status !== 'escalated') return;
  const { escalation } = outcome;
  const { packageId, repoName, from, to, action } = escalation;
  deps.logger.warn({ event: 'cve.rematch.escalated', packageId, repo: repoName, from, to, action });
  if (action === 'retire') deps.notifyJobs();
  deps.observer?.escalated(escalation);
}

/** État d'un passage : bilan, séries d'échecs ouvertes avant lui, échecs de ce passage. */
interface RematchRun {
  readonly summary: RematchSummary;
  readonly failing: ReadonlySet<string>;
  readonly failures: RematchFailure[];
  succeeded: number;
}

async function rematchOne(
  deps: RematchDeps,
  candidate: RematchCandidate,
  run: RematchRun,
  signal: AbortSignal | undefined,
): Promise<void> {
  try {
    const outcome = await rematchPackage(deps, candidate, run.failing.has(candidate.id), signal);
    count(run.summary, outcome);
    if (outcome.status !== 'skipped') run.succeeded++;
    reportEscalation(deps, outcome);
  } catch (error) {
    // Arrêt du processus : le job est repris au démarrage suivant, depuis le début (rien n'est réécrit).
    if (signal?.aborted) throw error;
    const code = codeOf(error);
    const { summary } = run;
    summary.checked++;
    summary.failed++;
    if (summary.failures.length < MAX_LISTED_FAILURES) summary.failures.push({ packageId: candidate.id, code });
    const { id: packageId, repoName, name, version, arch } = candidate;
    run.failures.push({ packageId, repoName, name, version, arch, code });
    deps.logger.warn({ event: 'cve.rematch.failed', packageId, code });
  }
}

/**
 * Échec propre au paquet : tout code hors environnement, ou un code d'environnement alors que d'autres paquets
 * ont été analysés dans le même passage.
 */
function isPackageFailure(failure: RematchFailure, run: RematchRun): boolean {
  if (!ENVIRONMENT_CODES.has(failure.code)) return true;
  return run.succeeded > 0;
}

/** Ouvre une série pour chaque paquet qui n'en avait pas : audit par paquet, puis observateur. */
function recordFailures(deps: RematchDeps, run: RematchRun, at: number): void {
  for (const failure of run.failures) {
    if (run.failing.has(failure.packageId)) continue;
    if (!isPackageFailure(failure, run)) continue;
    const entry = { at, actor: ACTOR, ip: null, action: REMATCH_FAILED_ACTION, target: failure.packageId };
    tx(deps.db, (t) => deps.recorder.record(t, { ...entry, details: { code: failure.code } }));
    deps.observer?.failed(failure);
  }
}

/** Réanalyse tous les paquets approuvés ; rend le bilan, journalisé et audité (`cve.rematch`). */
export async function runRematch(deps: RematchDeps, signal?: AbortSignal): Promise<RematchSummary> {
  const failing = new Set(openRematchFailures(deps.db).keys());
  const run: RematchRun = { summary: emptySummary(), failing, failures: [], succeeded: 0 };
  for (const candidate of listRematchCandidates(deps.db)) {
    if (signal?.aborted) throw new LockmasterError('REMATCH_ABORTED', 're-matching interrompu');
    await rematchOne(deps, candidate, run, signal);
  }
  const { summary } = run;
  const at = deps.clock.now().getTime();
  recordFailures(deps, run, at);
  const details = { ...summary };
  tx(deps.db, (t) =>
    deps.recorder.record(t, { at, actor: ACTOR, ip: null, action: 'cve.rematch', target: null, details }),
  );
  deps.logger.info({ event: 'cve.rematch.completed', ...summary });
  return summary;
}

export function rematchJobHandler(deps: RematchDeps): JobHandler {
  return async (_job, signal) => {
    await runRematch(deps, signal);
  };
}
