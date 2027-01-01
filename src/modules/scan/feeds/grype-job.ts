import { enqueueJob } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { isDatabaseInstalled } from '../grype-database.js';
import type { GrypeDbUpdateJobDeps, VulnDatabaseSchedule, VulnDatabaseScheduleOptions } from './types.js';

// Job grype.db_update (docs/04 §6) : mis en file par feeds.refresh, et au démarrage tant qu'aucune base n'est
// installée. `serve` le confie à un exécuteur qui ne traite que lui : le téléchargement peut durer jusqu'à
// `scanners.grype.update_timeout` sans retarder publication, retrait ni vérification des cibles.

export const GRYPE_DB_UPDATE_JOB_KIND = 'grype.db_update';

export function createVulnDatabaseSchedule(options: VulnDatabaseScheduleOptions): VulnDatabaseSchedule {
  return {
    enqueue() {
      const job = {
        id: options.newId(),
        kind: GRYPE_DB_UPDATE_JOB_KIND,
        payload: {},
        dedupeKey: GRYPE_DB_UPDATE_JOB_KIND,
        runAfter: options.clock.now().getTime(),
        createdBy: null,
      };
      const queued = tx(options.db, (t) => enqueueJob(t, job));
      if (queued) options.notify();
    },
    isInstalled() {
      return isDatabaseInstalled(options.rootDir);
    },
  };
}

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError) return error.code;
  return 'FEED_FAILED';
}

/**
 * Un échec est signalé comme celui d'un flux, puis relancé : la file rejoue le job avec un délai croissant.
 * Réussie ou non, la mise à jour prévient la suite de la chaîne (re-matching, docs/04 §5) : une panne du
 * téléchargement ne suspend pas la réévaluation, et GRYPE_DB_STALE l'arrête si la base installée est trop
 * vieille. L'échec de cette suite est journalisé sans faire rejouer une mise à jour déjà faite.
 */
export function grypeDbUpdateJobHandler(deps: GrypeDbUpdateJobDeps): JobHandler {
  return async (_job, signal) => {
    try {
      await deps.updater.update(signal);
    } catch (error) {
      const code = codeOf(error);
      deps.logger.warn({ event: 'feeds.failed', feed: 'grype', code });
      deps.observer?.feedFailed('grype', code);
      followUp(deps);
      throw error;
    }
    followUp(deps);
  };
}

function followUp(deps: GrypeDbUpdateJobDeps): void {
  try {
    deps.databasesUpdated?.();
  } catch (error) {
    deps.logger.error({ event: 'feeds.followup_failed', code: codeOf(error) });
  }
}
