import { feedState } from '#db/repos/feeds.js';
import { tx } from '#db/tx.js';
import { DailySchedule } from '#jobs/daily.js';
import { enqueueFeedsRefresh, feedsRefreshJobHandler } from './job.js';
import type { FeedName, FeedsRefreshOptions, FeedsRefreshService } from './types.js';

// Assemblage du job feeds.refresh pour `serve` (docs/04 §6) : mise en file chaque jour à `refresh_at`, et
// dès le démarrage si un flux n'a jamais été lu. Tant que KEV manque, le moteur de politique tient
// l'appartenance au catalogue pour inconnue (docs/04 §3) : autant ne pas attendre la nuit suivante.

const FEEDS: readonly FeedName[] = ['kev', 'epss'];

export function createFeedsRefresh(options: FeedsRefreshOptions): FeedsRefreshService {
  const { jobDeps, newId, notifyJobs } = options;
  const { db, clock, logger } = jobDeps;

  const enqueue = () => {
    const now = clock.now().getTime();
    const queued = tx(db, (t) => enqueueFeedsRefresh(t, { id: newId(), now, createdBy: null }));
    if (queued) notifyJobs();
  };
  const schedule = new DailySchedule({
    clock,
    at: options.refreshAt,
    run: enqueue,
    onError: () => logger.error({ event: 'feeds.schedule_failed' }),
  });

  return {
    handler: feedsRefreshJobHandler(jobDeps),
    start() {
      schedule.start();
      if (jobDeps.offline) return;
      const neverFetched = FEEDS.some((feed) => (feedState(db, feed)?.fetchedAt ?? null) === null);
      if (neverFetched) enqueue();
      // Sans base, toute analyse échoue (GRYPE_DB_MISSING) : la télécharger sans attendre la nuit.
      const { vulnDatabase } = jobDeps;
      const isGrypeDatabaseMissing = vulnDatabase !== undefined && !vulnDatabase.isInstalled();
      if (isGrypeDatabaseMissing) vulnDatabase.enqueue();
    },
    stop() {
      schedule.stop();
    },
  };
}
