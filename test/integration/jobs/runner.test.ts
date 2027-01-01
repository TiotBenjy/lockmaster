import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { claimJob, enqueueJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { JobRunner, retryDelay } from '#jobs/runner.js';
import type { JobHandler } from '#jobs/types.js';
import { testDeps } from '#test/helpers/deps.js';

// File de jobs persistante (docs/01 §4, R3) : coalescence des demandes en file, reprise après un arrêt,
// rejeu avec délai croissant, seul un code d'erreur stable enregistré.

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

let jobCounter = 0;
function enqueue(dedupeKey: string | null, kind = 'publish'): boolean {
  jobCounter++;
  return tx(db, (t) =>
    enqueueJob(t, {
      id: `job-${jobCounter}`,
      kind,
      payload: { repo: 'interne' },
      dedupeKey,
      runAfter: now,
      createdBy: null,
    }),
  );
}

function runner(handlers: Record<string, JobHandler>, maxAttempts = 3): JobRunner {
  return new JobRunner({ db, clock, logger, handlers, maxAttempts });
}

describe('file de jobs', () => {
  it('coalesce deux demandes de même clé en file, et en accepte une nouvelle une fois le job démarré', () => {
    expect(enqueue('publish:interne:stable')).toBe(true);
    expect(enqueue('publish:interne:stable')).toBe(false);
    const claimed = tx(db, (t) => claimJob(t, ['publish'], now));
    expect(claimed?.attempts).toBe(1);
    expect(enqueue('publish:interne:stable')).toBe(true);
  });

  it('exécute un job et le marque réussi', async () => {
    enqueue('a');
    const seen: unknown[] = [];
    const count = await runner({ publish: async (job) => void seen.push(job.payload) }).drain();
    expect(count).toBe(1);
    expect(seen).toEqual([{ repo: 'interne' }]);
    expect(listJobs(db, 'publish')[0]?.state).toBe('succeeded');
  });

  it('rejoue un échec plus tard avec le seul code stable, puis abandonne après le maximum de tentatives', async () => {
    enqueue('a');
    const failing = runner({
      publish: async () => {
        throw new Error('/var/lib/lockmaster/secret : détail système');
      },
    });
    await failing.drain();
    let job = listJobs(db, 'publish')[0];
    expect(job).toMatchObject({ state: 'queued', error: 'JOB_FAILED', runAfter: now + retryDelay(1) });

    for (let attempt = 2; attempt <= 3; attempt++) {
      now += 60 * 60_000;
      await failing.drain();
    }
    job = listJobs(db, 'publish')[0];
    expect(job).toMatchObject({ state: 'failed', attempts: 3, error: 'JOB_FAILED' });
  });

  it("n'abandonne jamais un type déclaré sans plafond : il reste en file au-delà du maximum", async () => {
    enqueue('a', 'publish.retire');
    const handlers = {
      'publish.retire': async () => {
        throw new LockmasterError('RETIRE_TARGET_FAILED', 'cible injoignable');
      },
    };
    const failing = new JobRunner({
      db,
      clock,
      logger,
      handlers,
      maxAttempts: 2,
      unlimitedRetryKinds: ['publish.retire'],
    });
    for (let attempt = 1; attempt <= 4; attempt++) {
      await failing.drain();
      now += 60 * 60_000;
    }
    const job = listJobs(db, 'publish.retire')[0];
    expect(job).toMatchObject({ state: 'queued', attempts: 4, error: 'RETIRE_TARGET_FAILED' });
    expect(job?.runAfter).toBe(now - 60 * 60_000 + retryDelay(4));
  });

  it("garde le code d'une LockmasterError et refuse un type de job sans gestionnaire", async () => {
    enqueue('a');
    await runner({
      publish: async () => {
        throw new LockmasterError('TARGET_UNAVAILABLE', 'cible injoignable');
      },
    }).drain();
    expect(listJobs(db, 'publish')[0]?.error).toBe('TARGET_UNAVAILABLE');
    enqueue(null, 'inconnu');
    expect(await runner({ publish: async () => undefined }).drain()).toBe(0);
    expect(listJobs(db, 'inconnu')[0]?.state).toBe('queued');
  });

  it('arrête un job en échec si une nouvelle demande de même clé est arrivée pendant son exécution', async () => {
    enqueue('cle');
    let calls = 0;
    await runner({
      publish: async () => {
        calls++;
        if (calls > 1) return;
        expect(enqueue('cle')).toBe(true);
        throw new LockmasterError('TARGET_UNAVAILABLE', 'panne');
      },
    }).drain();
    const states = listJobs(db, 'publish').map((record) => record.state);
    expect(states.sort()).toEqual(['failed', 'succeeded']);
  });

  it('rend sa clé au job rejoué : une nouvelle demande est alors coalescée avec lui', async () => {
    enqueue('cle');
    await runner({
      publish: async () => {
        throw new LockmasterError('TARGET_UNAVAILABLE', 'panne');
      },
    }).drain();
    expect(listJobs(db, 'publish')[0]).toMatchObject({ state: 'queued', dedupeKey: 'cle' });
    expect(enqueue('cle')).toBe(false);
  });

  it('reprend au démarrage un job resté en cours après un arrêt brutal', async () => {
    enqueue('a');
    tx(db, (t) => claimJob(t, ['publish'], now));
    expect(listJobs(db, 'publish')[0]?.state).toBe('running');
    const resumed = runner({ publish: async () => undefined });
    resumed.start();
    await resumed.stop();
    expect(listJobs(db, 'publish')[0]?.state).toBe('queued');
    expect(await runner({ publish: async () => undefined }).drain()).toBe(1);
  });

  it('au démarrage, ne reprend que les jobs de ses propres types', async () => {
    enqueue('a', 'grype.db_update');
    tx(db, (t) => claimJob(t, ['grype.db_update'], now));
    const publisher = runner({ publish: async () => undefined });
    publisher.start();
    await publisher.stop();
    expect(listJobs(db, 'grype.db_update')[0]?.state).toBe('running');
  });

  it('un exécuteur dédié à un job long ne retarde pas les jobs de l exécuteur principal', async () => {
    enqueue('grype', 'grype.db_update');
    let release: () => void = () => undefined;
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const updates = runner({ 'grype.db_update': () => blocked });
    const updating = updates.drain();
    enqueue('publish:interne:stable');
    expect(await runner({ publish: async () => undefined }).drain()).toBe(1);
    expect(listJobs(db, 'publish')[0]?.state).toBe('succeeded');
    expect(listJobs(db, 'grype.db_update')[0]?.state).toBe('running');
    release();
    await updating;
  });

  it('ne prend aucun job tant que sa condition est fausse : le job attend en file sans tentative', async () => {
    enqueue('a');
    let ready = false;
    const seen: string[] = [];
    const gated = new JobRunner({
      db,
      clock,
      logger,
      handlers: { publish: async (job) => void seen.push(job.id) },
      canClaim: () => ready,
    });
    expect(await gated.drain()).toBe(0);
    expect(seen).toEqual([]);
    expect(listJobs(db, 'publish')[0]).toMatchObject({ state: 'queued', attempts: 0 });
    ready = true;
    expect(await gated.drain()).toBe(1);
    expect(listJobs(db, 'publish')[0]?.state).toBe('succeeded');
  });

  it('double le délai de rejeu à chaque échec, plafonné à 15 minutes', () => {
    expect(retryDelay(1)).toBe(30_000);
    expect(retryDelay(2)).toBe(60_000);
    expect(retryDelay(3)).toBe(120_000);
    expect(retryDelay(20)).toBe(15 * 60_000);
  });
});

describe('types prioritaires', () => {
  /** Ordre d'exécution ; `onRetire` décide du sort de chaque retrait. */
  function prioritized(onRetire: () => Promise<void>, otherJobMs = 0) {
    const order: string[] = [];
    const record: JobHandler = async (job) => {
      order.push(job.id);
      now += otherJobMs;
    };
    const jobs = new JobRunner({
      db,
      clock,
      logger,
      handlers: {
        publish: record,
        'publish.resync': record,
        'publish.retire': async (job) => {
          order.push(job.id);
          await onRetire();
        },
      },
      unlimitedRetryKinds: ['publish.retire'],
      priorityKinds: ['publish.retire'],
    });
    return { jobs, order };
  }
  function add(id: string, kind: string, runAfter: number): void {
    tx(db, (t) => enqueueJob(t, { id, kind, payload: {}, dedupeKey: null, runAfter, createdBy: null }));
  }

  it('prend un retrait avant les publications et resynchronisations dues plus tôt, puis garde leur ordre', async () => {
    add('publish-2', 'publish', now - 2000);
    add('publish-1', 'publish', now - 4000);
    add('resync-1', 'publish.resync', now - 3000);
    add('retire-1', 'publish.retire', now);
    const { jobs, order } = prioritized(async () => undefined);
    await jobs.drain();
    expect(order).toEqual(['retire-1', 'publish-1', 'resync-1', 'publish-2']);
  });

  it('ne prend pas un retrait avant son heure', async () => {
    add('publish-1', 'publish', now);
    add('retire-1', 'publish.retire', now + 1);
    const { jobs, order } = prioritized(async () => undefined);
    await jobs.drain();
    expect(order).toEqual(['publish-1']);
  });

  it('des retraits lents, rejoués sans fin, n affament pas les autres jobs', async () => {
    // Un tour complet (20 min) dépasse le délai de rejeu plafonné (15 min) : il y a toujours un retrait dû.
    const RETIRES = 20;
    for (let i = 0; i < RETIRES; i++) add(`retire-${i}`, 'publish.retire', now);
    add('publish-1', 'publish', now);
    let published = false;
    const { jobs, order } = prioritized(async () => {
      now += 60_000;
      published = order.includes('publish-1');
      // Arrêt du test : sans lui, la file ne se viderait jamais.
      if (published || order.length > 10 * RETIRES) void jobs.stop();
      throw new LockmasterError('RETIRE_TARGET_FAILED', 'cible en panne');
    });
    await jobs.drain();
    expect(published).toBe(true);
    // Cinq essais prioritaires au plus par retrait, puis l'ordre normal.
    expect(order.indexOf('publish-1')).toBeLessThanOrEqual(5 * RETIRES);
  });

  it('garde la priorité après un échec passager, alors que le lot est encore dû', async () => {
    for (const id of ['publish-1', 'publish-2', 'publish-3']) add(id, 'publish', now - 1000);
    add('retire-1', 'publish.retire', now);
    let failures = 1;
    const { jobs, order } = prioritized(async () => {
      if (failures-- > 0) throw new LockmasterError('RETIRE_TARGET_FAILED', 'cible en panne');
    }, 60_000);
    await jobs.drain();
    expect(order).toEqual(['retire-1', 'publish-1', 'retire-1', 'publish-2', 'publish-3']);
  });

  it('reprend en priorité un retrait interrompu par l arrêt du service', async () => {
    add('publish-1', 'publish', now - 1000);
    add('retire-1', 'publish.retire', now);
    const interrupted = prioritized(async () => {
      void interrupted.jobs.stop();
      throw new Error('arrêt demandé');
    });
    await interrupted.jobs.drain();
    expect(interrupted.order).toEqual(['retire-1']);
    const resumed = prioritized(async () => undefined);
    await resumed.jobs.drain();
    expect(resumed.order).toEqual(['retire-1', 'publish-1']);
  });

  it('reprend en priorité un retrait interrompu par un arrêt brutal', async () => {
    add('publish-1', 'publish', now - 1000);
    add('retire-1', 'publish.retire', now);
    tx(db, (t) => claimJob(t, ['publish.retire'], now));
    const { jobs, order } = prioritized(async () => undefined);
    jobs.start();
    await vi.waitFor(() => expect(order).toHaveLength(2));
    await jobs.stop();
    expect(order).toEqual(['retire-1', 'publish-1']);
  });

  it('ne prend pas un type prioritaire sans gestionnaire', () => {
    add('retire-1', 'publish.retire', now);
    expect(tx(db, (t) => claimJob(t, ['publish'], now, ['publish.retire']))).toBeUndefined();
  });
});
