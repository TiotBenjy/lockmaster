import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { claimJob, completeJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { createRematchSchedule, REMATCH_JOB_KIND, rematchJobHandler } from '#pipeline/rematch.js';
import { grypeDbUpdateJobHandler } from '#scan/feeds/grype-job.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { FakeVulnDatabaseUpdater } from '#test/fakes/vuln-database-updater.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testDeps } from '#test/helpers/deps.js';

// Planification du job cve.rematch (docs/04 §5) : un seul en attente, exécuteur réveillé ; le gestionnaire
// réanalyse le catalogue et audite son bilan même sans paquet approuvé.

const NOW = new Date('2027-01-01T03:30:00Z');
let db: Db;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
});
afterEach(() => db.close());

describe('mise en file de cve.rematch', () => {
  it('met un seul job en file et réveille son exécuteur', () => {
    let notified = 0;
    let ids = 0;
    const schedule = createRematchSchedule({
      db,
      clock: new FakeClock(NOW),
      newId: () => `rematch-${ids++}`,
      notify: () => {
        notified++;
      },
    });
    schedule.enqueue();
    schedule.enqueue();
    expect(listJobs(db, REMATCH_JOB_KIND).map((job) => job.state)).toEqual(['queued']);
    expect(notified).toBe(1);
  });
});

describe('un passage par cycle quotidien', () => {
  const HOUR = 3_600_000;
  const GRYPE_JOB = { id: 'grype', kind: 'grype.db_update', payload: {}, state: 'running', runAfter: 0 } as const;

  it('trois échecs successifs de grype.db_update : un seul cve.rematch pour le cycle', async () => {
    const clock = new FakeClock(NOW);
    let ids = 0;
    const schedule = createRematchSchedule({ db, clock, newId: () => `rematch-${ids++}`, notify: () => undefined });
    const updater = new FakeVulnDatabaseUpdater();
    updater.failure = new LockmasterError('GRYPE_DB_DOWNLOAD', 'hôte injoignable');
    const handler = grypeDbUpdateJobHandler({
      updater,
      logger: testDeps().logger,
      databasesUpdated: () => schedule.enqueue(),
    });
    for (let attempt = 1; attempt <= 3; attempt++) {
      const job = { ...GRYPE_JOB, attempts: attempt, error: null, dedupeKey: null };
      await expect(handler(job, new AbortController().signal)).rejects.toBeInstanceOf(LockmasterError);
      // Le passage mis en file s'exécute avant la tentative suivante : sa clé de déduplication disparaît.
      tx(db, (t) => {
        const claimed = claimJob(t, [REMATCH_JOB_KIND], clock.now().getTime());
        if (claimed !== undefined) completeJob(t, claimed.id, clock.now().getTime());
      });
      clock.advance(HOUR);
    }
    expect(listJobs(db, REMATCH_JOB_KIND)).toHaveLength(1);
  });

  it('le cycle suivant remet un passage en file', () => {
    const clock = new FakeClock(NOW);
    let ids = 0;
    const schedule = createRematchSchedule({ db, clock, newId: () => `rematch-${ids++}`, notify: () => undefined });
    schedule.enqueue();
    tx(db, (t) => {
      const claimed = claimJob(t, [REMATCH_JOB_KIND], clock.now().getTime());
      if (claimed !== undefined) completeJob(t, claimed.id, clock.now().getTime());
    });
    clock.advance(24 * HOUR);

    schedule.enqueue();

    expect(listJobs(db, REMATCH_JOB_KIND)).toHaveLength(2);
  });
});

describe('gestionnaire de cve.rematch', () => {
  it('réanalyse le catalogue et audite le bilan', async () => {
    const clock = new FakeClock(NOW);
    const handler = rematchJobHandler({
      db,
      recorder: new SqliteAuditLog(db),
      clock,
      newId: createIdGenerator(clock, new FakeRandom('rematch-job')),
      logger: testDeps().logger,
      vulns: new FakeVulnScanner(),
      notifyJobs: () => undefined,
    });
    const job = { id: 'job', kind: REMATCH_JOB_KIND, payload: {}, state: 'running', attempts: 1, runAfter: 0 } as const;
    await handler({ ...job, error: null, dedupeKey: null }, new AbortController().signal);
    const audit = db.prepare("SELECT details FROM audit_event WHERE action = 'cve.rematch'").get() as {
      details: string;
    };
    expect(JSON.parse(audit.details)).toMatchObject({ checked: 0, failed: 0 });
  });
});
