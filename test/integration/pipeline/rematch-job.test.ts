import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { putFeedState } from '#db/repos/feeds.js';
import { claimJob, completeJob, enqueueJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import { createRematchSchedule, REMATCH_JOB_KIND, rematchJobHandler } from '#pipeline/rematch.js';
import { grypeDbUpdateJobHandler } from '#scan/feeds/grype-job.js';
import type { VulnDatabaseUpdater } from '#scan/feeds/types.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testDeps } from '#test/helpers/deps.js';

// Planification du job cve.rematch (docs/04 §5) : un seul en attente, exécuteur réveillé ; le gestionnaire
// réanalyse le catalogue et audite son bilan même sans paquet approuvé.

const NOW = new Date('2027-01-01T03:30:00Z');
const REFRESH_AT = { hour: 3, minute: 0 };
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
      cycleAt: REFRESH_AT,
      logger: testDeps().logger,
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

describe('un passage par cycle quotidien, plus un par nouvelle base Grype', () => {
  const HOUR = 3_600_000;
  const GRYPE_JOB = { id: 'grype', kind: 'grype.db_update', payload: {}, state: 'running', runAfter: 0 } as const;
  const OLD_BASE = 'v6.0.2 2026-12-31T04:00:00.000Z';
  const NEW_BASE = 'v6.0.2 2027-01-01T04:00:00.000Z';
  /** Heure locale : le cycle commence à refresh_at, à l'heure locale du serveur. */
  const local = (day: number, hour: number) => new Date(2027, 0, day, hour, 0);

  function installBase(version: string): void {
    tx(db, (t) => putFeedState(t, { name: 'grype', version, fetchedAt: 0, sha256: null }));
  }

  /** Mise à jour qui échoue `failures` fois, puis installe `version` (comme l'enregistre la bascule réelle). */
  function updater(failures: number, version: string): VulnDatabaseUpdater {
    let remaining = failures;
    return {
      async update() {
        if (remaining > 0) {
          remaining--;
          throw new LockmasterError('GRYPE_DB_DOWNLOAD', 'hôte injoignable');
        }
        installBase(version);
      },
    };
  }

  function setup(start: Date) {
    const clock = new FakeClock(start);
    const { logger, logs } = testDeps();
    let ids = 0;
    const schedule = createRematchSchedule({
      db,
      clock,
      newId: () => `rematch-${ids++}`,
      cycleAt: REFRESH_AT,
      logger,
      notify: () => undefined,
    });
    /** Le passage mis en file s'exécute : sa clé de déduplication disparaît. */
    const runQueuedPass = () =>
      tx(db, (t) => {
        const claimed = claimJob(t, [REMATCH_JOB_KIND], clock.now().getTime());
        if (claimed !== undefined) completeJob(t, claimed.id, clock.now().getTime());
      });
    /** Tentatives successives de grype.db_update, une par heure, chacune suivie de son passage éventuel. */
    async function attempts(count: number, update: VulnDatabaseUpdater): Promise<void> {
      const handler = grypeDbUpdateJobHandler({
        updater: update,
        logger: testDeps().logger,
        databasesUpdated: () => schedule.enqueue(),
      });
      for (let attempt = 1; attempt <= count; attempt++) {
        const job = { ...GRYPE_JOB, attempts: attempt, error: null, dedupeKey: null };
        try {
          await handler(job, new AbortController().signal);
        } catch {
          // Échec attendu : la file rejouerait la tentative, le test la rejoue lui-même.
        }
        runQueuedPass();
        clock.advance(HOUR);
      }
    }
    return { clock, logs, schedule, runQueuedPass, attempts };
  }

  const passes = () => listJobs(db, REMATCH_JOB_KIND);

  /** Passage déjà terminé, mis en file à `runAfter` avec la charge utile donnée telle quelle. */
  function recordedPass(id: string, runAfter: Date, payload: Record<string, unknown>): void {
    tx(db, (t) => {
      enqueueJob(t, {
        id,
        kind: REMATCH_JOB_KIND,
        payload,
        dedupeKey: null,
        runAfter: runAfter.getTime(),
        createdBy: null,
      });
      completeJob(t, id, runAfter.getTime());
    });
  }

  it('trois échecs successifs de grype.db_update : un seul cve.rematch pour le cycle', async () => {
    installBase(OLD_BASE);
    const { attempts } = setup(local(1, 4));

    await attempts(3, updater(3, NEW_BASE));

    expect(passes()).toHaveLength(1);
  });

  it('première tentative en échec puis reprise réussie : un passage sur la nouvelle base dans le cycle', async () => {
    installBase(OLD_BASE);
    const { attempts } = setup(local(1, 4));

    await attempts(2, updater(1, NEW_BASE));

    expect(passes().map((job) => job.payload)).toEqual([{ grypeDb: NEW_BASE }, { grypeDb: OLD_BASE }]);
  });

  it('base inchangée après une mise à jour réussie : pas de deuxième passage dans le cycle', async () => {
    installBase(OLD_BASE);
    const { attempts } = setup(local(1, 4));

    await attempts(1, updater(0, NEW_BASE));
    await attempts(1, updater(0, NEW_BASE));

    expect(passes()).toHaveLength(1);
  });

  it('passage au démarrage à 14 h : celui de refresh_at le lendemain n est pas sauté', () => {
    const { clock, schedule, runQueuedPass } = setup(local(1, 14));
    schedule.enqueue();
    runQueuedPass();
    clock.advance(local(2, 3).getTime() - local(1, 14).getTime());

    schedule.enqueue();

    expect(passes()).toHaveLength(2);
  });

  it('horloge revenue en arrière : un passage daté du futur ne couvre pas la base installée', () => {
    installBase(OLD_BASE);
    recordedPass('future', local(3, 4), { grypeDb: OLD_BASE });
    const { schedule } = setup(local(1, 4));

    schedule.enqueue();

    expect(passes()).toHaveLength(2);
  });

  it('un passage ancien ({}) ou de charge utile hors schéma ne couvre aucune base', () => {
    installBase(OLD_BASE);
    recordedPass('legacy', local(1, 3), {});
    recordedPass('unreadable', local(1, 3), { grypeDb: 42 });
    const { schedule } = setup(local(1, 4));

    expect(() => schedule.enqueue()).not.toThrow();

    expect(passes().filter((job) => job.payload['grypeDb'] === OLD_BASE)).toHaveLength(1);
  });

  it('source qui annonce une base nouvelle à chaque tentative : trois passages au plus par cycle', () => {
    const { clock, logs, schedule, runQueuedPass } = setup(local(1, 4));
    for (let version = 1; version <= 5; version++) {
      installBase(`v6.0.2 2027-01-01T0${version}:00:00.000Z`);
      schedule.enqueue();
      runQueuedPass();
      clock.advance(HOUR);
    }

    expect(passes()).toHaveLength(3);
    const capped = logs.lines.filter((line) => line['event'] === 'cve.rematch.cycle_capped');
    expect(capped).toHaveLength(2);
    expect(capped[0]).toMatchObject({ level: 'warn' });

    clock.advance(local(2, 4).getTime() - clock.now().getTime());
    schedule.enqueue();
    expect(passes()).toHaveLength(4);
  });

  it('le cycle suivant remet un passage en file', () => {
    const { clock, schedule, runQueuedPass } = setup(local(1, 4));
    schedule.enqueue();
    runQueuedPass();
    clock.advance(24 * HOUR);

    schedule.enqueue();

    expect(passes()).toHaveLength(2);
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
