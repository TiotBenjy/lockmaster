import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { claimJob, enqueueJob, failJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { JobRunner, retryDelay } from '#jobs/runner.js';
import type { JobHandler, JobRunnerOptions } from '#jobs/types.js';
import { testDeps } from '#test/helpers/deps.js';

// Jobs restés en cours après un arrêt brutal (docs/01 §4, R3). Un job qui épuise la mémoire arrête le processus :
// repris aussitôt et sans fin, il tournerait en boucle et retarderait les retraits.

const MINUTE = 60_000;
const KEY = 'publish:interne:stable';
let db: Db;
let now: number;
const clock = { now: () => new Date(now) };
const logger = testDeps().logger;

beforeEach(() => {
  now = 1_800_000_000_000;
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, now);
});
afterEach(() => db.close());

let counter = 0;
function enqueue(kind: string, dedupeKey: string | null = null): boolean {
  counter++;
  const id = `job-${String(counter).padStart(3, '0')}`;
  return tx(db, (t) => enqueueJob(t, { id, kind, payload: {}, dedupeKey, runAfter: now, createdBy: null }));
}

/** Arrêt brutal pendant la tentative numéro `attempts` du seul job de ce type. */
function crashDuring(kind: string, attempts: number): void {
  tx(db, (t) => t.prepare('UPDATE job SET attempts = ? WHERE kind = ?').run(attempts - 1, kind));
  tx(db, (t) => claimJob(t, [kind], now));
}

/** Démarrage du service, arrêté avant d'avoir pris un job. */
async function restart(options: Partial<JobRunnerOptions> = {}): Promise<void> {
  const handlers = { publish: async () => undefined, 'publish.retire': async () => undefined };
  const runner = new JobRunner({ db, clock, logger, handlers, ...options });
  runner.start();
  await runner.stop();
}

describe('reprise après un arrêt brutal', () => {
  it('reprend sans attendre un job interrompu une seule fois', async () => {
    enqueue('publish');
    crashDuring('publish', 1);
    await restart();
    expect(listJobs(db, 'publish')[0]).toMatchObject({ state: 'queued', attempts: 1, runAfter: now });
  });

  it.each([2, 3, 10])('applique le délai de rejeu habituel à l interruption numéro %i', async (attempts) => {
    enqueue('publish');
    crashDuring('publish', attempts);
    await restart();
    expect(listJobs(db, 'publish')[0]).toMatchObject({
      state: 'queued',
      attempts,
      error: 'JOB_INTERRUPTED',
      runAfter: now + retryDelay(attempts),
    });
  });

  it('abandonne au maximum de tentatives, sauf un type sans plafond', async () => {
    enqueue('publish');
    enqueue('publish.retire');
    crashDuring('publish', 3);
    crashDuring('publish.retire', 3);
    await restart({ maxAttempts: 3, unlimitedRetryKinds: ['publish.retire'] });
    expect(listJobs(db, 'publish')[0]).toMatchObject({ state: 'failed', error: 'JOB_INTERRUPTED' });
    expect(listJobs(db, 'publish.retire')[0]).toMatchObject({ state: 'queued', runAfter: now + retryDelay(3) });
  });

  it('regroupe une nouvelle demande avec le job interrompu, sans annuler son délai', async () => {
    enqueue('publish', KEY);
    crashDuring('publish', 2);
    await restart();
    expect(enqueue('publish', KEY)).toBe(false);
    expect(listJobs(db, 'publish')).toMatchObject([{ attempts: 2, runAfter: now + retryDelay(2) }]);
  });

  it('transmet tentatives et délai à une demande identique arrivée pendant l exécution', async () => {
    enqueue('publish', KEY);
    crashDuring('publish', 4);
    expect(enqueue('publish', KEY)).toBe(true);
    await restart();
    const [waiting, interrupted] = listJobs(db, 'publish');
    expect(interrupted).toMatchObject({ state: 'failed', error: 'JOB_INTERRUPTED' });
    expect(waiting).toMatchObject({ state: 'queued', attempts: 4, runAfter: now + retryDelay(4), dedupeKey: KEY });
  });

  it('une publication qui arrête le processus à chaque essai ne retarde pas un retrait', async () => {
    enqueue('publish', KEY);
    let retireDelay = Number.POSITIVE_INFINITY;
    let retireAskedAt = 0;
    const started = now;
    // Chaque tour est une vie du processus : elle s'arrête quand la publication, prise, épuise la mémoire.
    for (let life = 1; life <= 12; life++) {
      if (life === 6) {
        enqueue('publish.retire');
        retireAskedAt = now;
      }
      await restart({ unlimitedRetryKinds: ['publish.retire'], priorityKinds: ['publish.retire'] });
      for (let second = 0; second < 15 * MINUTE; second += 1000) {
        const job = tx(db, (t) => claimJob(t, ['publish', 'publish.retire'], now, ['publish.retire']));
        now += 1000;
        if (job === undefined) continue;
        if (job.kind === 'publish') break;
        retireDelay = now - retireAskedAt;
        tx(db, (t) => t.prepare("UPDATE job SET state = 'succeeded' WHERE id = ?").run(job.id));
      }
      // Une nouvelle demande de publication à chaque vie ne relance pas la boucle.
      enqueue('publish', KEY);
    }
    expect(retireDelay).toBeLessThanOrEqual(1000);
    // Sans délai entre les vies, douze arrêts tiendraient en douze secondes.
    expect(now - started).toBeGreaterThan(60 * MINUTE);
  });

  it('ne laisse aucune clé de regroupement à un job terminé', async () => {
    enqueue('publish', KEY);
    const publish: JobHandler = async () => undefined;
    await new JobRunner({ db, clock, logger, handlers: { publish } }).drain();
    expect(listJobs(db, 'publish')[0]).toMatchObject({ state: 'succeeded', dedupeKey: null });
  });
});

describe('type à reprendre sans tarder (retrait)', () => {
  const RETIRE = 'publish.retire';
  const urgent = { unlimitedRetryKinds: [RETIRE], priorityKinds: [RETIRE], promptResumeKinds: [RETIRE] };
  const claim = () => tx(db, (t) => claimJob(t, ['publish', RETIRE], now, [RETIRE], [RETIRE]));

  it('reprend en une minute, avant les autres jobs dus, un retrait interrompu à sa neuvième tentative', async () => {
    enqueue('publish');
    enqueue(RETIRE);
    crashDuring(RETIRE, 9);
    await restart(urgent);
    expect(listJobs(db, RETIRE)[0]).toMatchObject({ state: 'queued', attempts: 9, runAfter: now + MINUTE });
    now += MINUTE;
    expect(claim()).toMatchObject({ kind: RETIRE, attempts: 10 });
  });

  it('ne lui garde pas cette priorité après un échec ordinaire', async () => {
    enqueue('publish');
    enqueue(RETIRE);
    crashDuring(RETIRE, 9);
    const [job] = listJobs(db, RETIRE);
    if (job === undefined) throw new Error('job absent');
    tx(db, (t) => failJob(t, job, 'RETIRE_TARGET_FAILED', now, now + 1));
    now += MINUTE;
    expect(claim()).toMatchObject({ kind: 'publish' });
  });

  it('transmet priorité et délai court à une demande identique arrivée pendant l exécution', async () => {
    enqueue('publish');
    enqueue(RETIRE, 'retire:paquet');
    crashDuring(RETIRE, 9);
    enqueue(RETIRE, 'retire:paquet');
    await restart(urgent);
    now += MINUTE;
    expect(claim()).toMatchObject({ kind: RETIRE, attempts: 10 });
  });

  it('ne change rien pour un type seulement prioritaire', async () => {
    enqueue('publish');
    crashDuring('publish', 9);
    await restart({ priorityKinds: ['publish'] });
    expect(listJobs(db, 'publish')[0]).toMatchObject({ runAfter: now + retryDelay(9) });
  });
});

describe('abandon', () => {
  it('prévient le type concerné, avec le code de l erreur, à un arrêt brutal comme à un échec ordinaire', async () => {
    const abandoned: string[] = [];
    const onAbandoned = {
      publish: (_t: unknown, job: { attempts: number }, code: string) => void abandoned.push(`${job.attempts} ${code}`),
    };
    enqueue('publish');
    crashDuring('publish', 3);
    await restart({ maxAttempts: 3, onAbandoned });
    expect(abandoned).toEqual(['3 JOB_INTERRUPTED']);

    enqueue('publish');
    const handlers = { publish: () => Promise.reject(new Error('panne')) };
    await new JobRunner({ db, clock, logger, handlers, maxAttempts: 1, onAbandoned }).drain();
    expect(abandoned).toEqual(['3 JOB_INTERRUPTED', '1 JOB_FAILED']);
  });
});
