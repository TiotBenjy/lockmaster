import { afterEach, beforeEach, expect, it } from 'vitest';
import { createSessionPurge, SESSIONS_PURGE_JOB_KIND } from '#auth/session-purge.js';
import { JobRunner } from '#jobs/runner.js';
import { createLogger } from '#log';
import { AuthBench, MINUTE_MS, SESSION_POLICY } from '#test/helpers/auth-bench.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';

// Purge des sessions expirées (job sessions.purge), par la vraie file de jobs.

let bench: AuthBench;
beforeEach(() => {
  bench = new AuthBench('session-purge');
});
afterEach(() => bench.close());

it('supprime les sessions expirées ou inactives, garde les autres, sans doubler le job', async () => {
  const { id } = await bench.addAccount('alice');
  bench.openSession(id);
  bench.openSession(id);
  bench.clock.advance(SESSION_POLICY.idleTimeoutMs - MINUTE_MS);
  const kept = bench.openSession(id);
  bench.clock.advance(MINUTE_MS);

  const logs = new LogCapture();
  const logger = createLogger(testConfig().log, logs);
  const { db, clock, newId } = bench;
  let notified = 0;
  const notifyJobs = () => {
    notified += 1;
  };
  const purge = createSessionPurge({ db, clock, logger, newId, sessions: SESSION_POLICY, notifyJobs });
  purge.start();
  purge.start();
  purge.stop();
  expect(notified).toBe(1);
  expect(db.prepare('SELECT kind FROM job').all()).toEqual([{ kind: SESSIONS_PURGE_JOB_KIND }]);

  const runner = new JobRunner({ db, clock, logger, handlers: { [SESSIONS_PURGE_JOB_KIND]: purge.handler } });
  runner.start();
  await expect.poll(() => bench.sessionCount()).toBe(1);
  await runner.stop();
  expect(db.prepare('SELECT id_hash FROM session').get()).toEqual({ id_hash: kept.id });
  expect(logs.lines.find((line) => line['event'] === 'auth.sessions_purged')).toMatchObject({ count: 2 });
});
