import { enqueueJob } from '#db/repos/jobs.js';
import { deleteExpiredSessions } from '#db/repos/sessions.js';
import { tx } from '#db/tx.js';
import { DailySchedule } from '#jobs/daily.js';
import type { SessionPurge, SessionPurgeOptions } from './session-purge.types.js';

// Job `sessions.purge` : au démarrage puis chaque jour, supprime les sessions expirées. Elles sont déjà refusées
// à la lecture (sessions.ts) : la purge ne fait que libérer la place, d'où un journal et pas d'audit.

export const SESSIONS_PURGE_JOB_KIND = 'sessions.purge';
const PURGE_AT = { hour: 3, minute: 15 };

export function createSessionPurge(options: SessionPurgeOptions): SessionPurge {
  const { db, clock, logger, newId, sessions, notifyJobs } = options;

  const enqueue = () => {
    const job = {
      id: newId(),
      kind: SESSIONS_PURGE_JOB_KIND,
      payload: {},
      dedupeKey: SESSIONS_PURGE_JOB_KIND,
      runAfter: clock.now().getTime(),
      createdBy: null,
    };
    if (tx(db, (t) => enqueueJob(t, job))) notifyJobs();
  };
  const schedule = new DailySchedule({
    clock,
    at: PURGE_AT,
    run: enqueue,
    onError: (error) => logger.error({ event: 'auth.purge_schedule_failed', err: error }, 'session purge not queued'),
  });

  return {
    handler: async () => {
      const now = clock.now().getTime();
      const count = tx(db, (t) => deleteExpiredSessions(t, { now, idleSince: now - sessions.idleTimeoutMs }));
      logger.info({ event: 'auth.sessions_purged', count }, 'expired sessions deleted');
    },
    start() {
      enqueue();
      schedule.start();
    },
    stop: () => schedule.stop(),
  };
}
