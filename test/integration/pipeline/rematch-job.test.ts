import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { listJobs } from '#db/repos/jobs.js';
import { createIdGenerator } from '#domain/id.js';
import { createRematchSchedule, REMATCH_JOB_KIND, rematchJobHandler } from '#pipeline/rematch.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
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
