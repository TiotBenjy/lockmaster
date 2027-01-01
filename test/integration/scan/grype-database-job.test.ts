import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { listJobs } from '#db/repos/jobs.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import { LockmasterError } from '#domain/errors.js';
import {
  createVulnDatabaseSchedule,
  GRYPE_DB_UPDATE_JOB_KIND,
  grypeDbUpdateJobHandler,
} from '#scan/feeds/grype-job.js';
import type { FeedFailureObserver } from '#scan/feeds/types.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeVulnDatabaseUpdater } from '#test/fakes/vuln-database-updater.js';
import { testDeps } from '#test/helpers/deps.js';

// Job grype.db_update (docs/04 §6) : mis en file par feeds.refresh et au démarrage si aucune base n'est
// installée, traité par son propre exécuteur pour ne pas retarder la publication pendant un long
// téléchargement. Un échec est signalé comme celui d'un flux, puis rejoué par la file.

const NOW = new Date('2026-12-31T03:00:00Z');
const root = mkdtempSync(join(tmpdir(), 'lockmaster-grype-job-'));
let db: Db;
let rootDir: string;
let testIndex = 0;

beforeEach(() => {
  testIndex++;
  rootDir = join(root, `vulndb-${testIndex}`);
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
});
afterEach(() => db.close());
afterAll(() => rmSync(root, { recursive: true, force: true }));

function schedule() {
  let notified = 0;
  let ids = 0;
  const scheduled = createVulnDatabaseSchedule({
    db,
    clock: new FakeClock(NOW),
    newId: () => `grype-job-${ids++}`,
    rootDir,
    notify: () => {
      notified++;
    },
  });
  return { scheduled, notified: () => notified };
}

const JOB: JobRecord = {
  id: 'job',
  kind: GRYPE_DB_UPDATE_JOB_KIND,
  payload: {},
  state: 'running',
  attempts: 1,
  runAfter: 0,
  error: null,
  dedupeKey: null,
};

describe('mise en file de grype.db_update', () => {
  it('met un seul job en file et réveille son exécuteur', () => {
    const { scheduled, notified } = schedule();
    scheduled.enqueue();
    scheduled.enqueue();
    expect(listJobs(db, GRYPE_DB_UPDATE_JOB_KIND).map((job) => job.state)).toEqual(['queued']);
    expect(notified()).toBe(1);
  });

  it('sait si une base est installée (lien current)', () => {
    const { scheduled } = schedule();
    expect(scheduled.isInstalled()).toBe(false);
    mkdirSync(join(rootDir, `gen-${'a'.repeat(32)}`), { recursive: true });
    symlinkSync(`gen-${'a'.repeat(32)}`, join(rootDir, 'current'));
    expect(scheduled.isInstalled()).toBe(true);
  });
});

describe('gestionnaire de grype.db_update', () => {
  it('lance la mise à jour', async () => {
    const updater = new FakeVulnDatabaseUpdater();
    await grypeDbUpdateJobHandler({ updater, logger: testDeps().logger })(JOB, new AbortController().signal);
    expect(updater.updates).toBe(1);
  });

  it('une mise à jour réussie prévient la suite de la chaîne (re-matching)', async () => {
    let followed = 0;
    const deps = {
      updater: new FakeVulnDatabaseUpdater(),
      logger: testDeps().logger,
      databasesUpdated: () => followed++,
    };
    await grypeDbUpdateJobHandler(deps)(JOB, new AbortController().signal);
    expect(followed).toBe(1);
  });

  it('un échec de la suite est journalisé sans faire rejouer la mise à jour', async () => {
    const updater = new FakeVulnDatabaseUpdater();
    const { logger, logs } = testDeps();
    const databasesUpdated = () => {
      throw new Error('base verrouillée');
    };
    await grypeDbUpdateJobHandler({ updater, logger, databasesUpdated })(JOB, new AbortController().signal);
    expect(updater.updates).toBe(1);
    expect(logs.lines).toContainEqual(expect.objectContaining({ event: 'feeds.followup_failed' }));
  });

  it('un échec est journalisé, signalé à l observateur, prévient la suite et fait rejouer le job', async () => {
    const updater = new FakeVulnDatabaseUpdater();
    updater.failure = new LockmasterError('GRYPE_DB_ROLLBACK', 'base plus ancienne');
    const failures: string[] = [];
    const observer: FeedFailureObserver = { feedFailed: (feed, code) => failures.push(`${feed} ${code}`) };
    const { logger, logs } = testDeps();
    let followed = 0;
    const handler = grypeDbUpdateJobHandler({ updater, logger, observer, databasesUpdated: () => followed++ });
    await expect(handler(JOB, new AbortController().signal)).rejects.toMatchObject({ code: 'GRYPE_DB_ROLLBACK' });
    // Le re-matching part quand même : GRYPE_DB_STALE l'arrête si la base installée est trop vieille.
    expect(followed).toBe(1);
    expect(failures).toEqual(['grype GRYPE_DB_ROLLBACK']);
    expect(logs.lines).toContainEqual(
      expect.objectContaining({ event: 'feeds.failed', feed: 'grype', code: 'GRYPE_DB_ROLLBACK' }),
    );
  });
});
