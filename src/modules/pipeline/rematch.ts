import { enqueueJob } from '#db/repos/jobs.js';
import { listRematchCandidates } from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { Clock } from '#domain/ports.js';
import { FormatError } from '#formats/common/errors.js';
import type { JobHandler } from '#jobs/types.js';
import type { RematchDeps, RematchPackageOutcome, RematchSummary } from './rematch.types.js';
import { rematchPackage } from './rematch-package.js';

// Job `cve.rematch` (docs/04 §5) : chaque paquet approuvé est réanalysé à son tour (rematch-package.ts). Il suit
// la mise à jour des bases : mis en file par un `grype.db_update` réussi, ou, sans mise à jour en ligne de la
// base Grype, à la fin de `feeds.refresh`. Son exécuteur ne traite que lui, et l'analyseur est partagé avec le
// pipeline (une analyse Grype à la fois) : il ne retarde ni publication ni retrait. L'échec d'un paquet est
// journalisé, compté et audité dans le bilan, sans arrêter les autres ni changer l'état du paquet ; le job reste
// rejouable (un passage sans changement n'écrit rien).

export const REMATCH_JOB_KIND = 'cve.rematch';
const ACTOR = 'system';
/** Paquets en échec listés dans le bilan audité (le nombre total est toujours exact). */
const MAX_LISTED_FAILURES = 20;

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

async function rematchOne(
  deps: RematchDeps,
  candidate: RematchCandidate,
  summary: RematchSummary,
  signal: AbortSignal | undefined,
): Promise<void> {
  try {
    const outcome = await rematchPackage(deps, candidate, signal);
    count(summary, outcome);
    reportEscalation(deps, outcome);
  } catch (error) {
    // Arrêt du processus : le job est repris au démarrage suivant, depuis le début (rien n'est réécrit).
    if (signal?.aborted) throw error;
    const code = codeOf(error);
    summary.checked++;
    summary.failed++;
    if (summary.failures.length < MAX_LISTED_FAILURES) summary.failures.push({ packageId: candidate.id, code });
    deps.logger.warn({ event: 'cve.rematch.failed', packageId: candidate.id, code });
  }
}

/** Réanalyse tous les paquets approuvés ; rend le bilan, journalisé et audité (`cve.rematch`). */
export async function runRematch(deps: RematchDeps, signal?: AbortSignal): Promise<RematchSummary> {
  const summary = emptySummary();
  for (const candidate of listRematchCandidates(deps.db)) {
    if (signal?.aborted) throw new LockmasterError('REMATCH_ABORTED', 're-matching interrompu');
    await rematchOne(deps, candidate, summary, signal);
  }
  const at = deps.clock.now().getTime();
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
