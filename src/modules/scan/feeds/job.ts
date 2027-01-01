import { enqueueJob } from '#db/repos/jobs.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { refreshEpss, refreshKev } from './refresh.js';
import type { FeedName, FeedRefreshDeps, FeedsJobDeps } from './types.js';

// Job `feeds.refresh` (docs/04 §6) : KEV, puis EPSS, puis la mise en file du job grype.db_update si la mise à
// jour automatique de la base Grype est active (grype-job.ts, exécuteur à part), sinon celle du re-matching
// (`databasesUpdated`, docs/04 §5). Chaque étape est indépendante : l'échec de l'une n'empêche pas les suivantes. S'il y a eu un
// échec, le job échoue à la fin et la file le rejoue avec un délai croissant ; les flux déjà à jour sont
// alors reconnus à leur sha256 et ne sont pas réécrits.

export const FEEDS_REFRESH_JOB_KIND = 'feeds.refresh';

/** Met en file un rafraîchissement ; rend faux s'il y en a déjà un en attente. */
export function enqueueFeedsRefresh(t: Tx, request: { id: string; now: number; createdBy: string | null }): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: FEEDS_REFRESH_JOB_KIND,
    payload: {},
    dedupeKey: FEEDS_REFRESH_JOB_KIND,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
}

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError) return error.code;
  return 'FEED_FAILED';
}

/** Étape du job ; son résultat n'est pas lu (chaque étape journalise le sien). */
type Step = readonly [FeedName | 'grype', (signal: AbortSignal) => Promise<unknown>];

function steps(deps: FeedsJobDeps): Step[] {
  const feedDeps: FeedRefreshDeps = deps;
  const list: Step[] = [
    ['kev', (signal) => refreshKev(feedDeps, signal)],
    ['epss', (signal) => refreshEpss(feedDeps, signal)],
  ];
  const { vulnDatabase } = deps;
  if (vulnDatabase !== undefined) list.push(['grype', async () => vulnDatabase.enqueue()]);
  return list;
}

/**
 * Suite de la chaîne (re-matching, docs/04 §5), que les flux réussissent ou non : un flux en panne reste
 * inconnu et présumé par la politique. Elle part d'ici, sauf si la mise à jour de la base Grype a été mise en
 * file : ce job-là la préviendra.
 */
function followUp(deps: FeedsJobDeps, failed: readonly string[]): void {
  const isGrypeQueued = deps.vulnDatabase !== undefined && !failed.includes('grype');
  if (isGrypeQueued) return;
  try {
    deps.databasesUpdated?.();
  } catch (error) {
    deps.logger.error({ event: 'feeds.followup_failed', code: codeOf(error) });
  }
}

export function feedsRefreshJobHandler(deps: FeedsJobDeps): JobHandler {
  return async (_job, signal) => {
    if (deps.offline) {
      deps.logger.info({ event: 'feeds.offline' });
      followUp(deps, []);
      return;
    }
    const failed: string[] = [];
    for (const [name, run] of steps(deps)) {
      try {
        await run(signal);
      } catch (error) {
        const code = codeOf(error);
        failed.push(name);
        deps.logger.warn({ event: 'feeds.failed', feed: name, code });
        deps.observer?.feedFailed(name, code);
      }
    }
    followUp(deps, failed);
    if (failed.length > 0) {
      throw new LockmasterError('FEEDS_REFRESH_FAILED', `flux en échec : ${failed.join(', ')}`);
    }
  };
}
