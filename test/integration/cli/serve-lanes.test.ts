import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { enqueueJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { REMATCH_JOB_KIND } from '#pipeline/rematch.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import { PUBLISH_JOB_KIND } from '#publish/job.js';
import { testDeps } from '#test/helpers/deps.js';

// Files de jobs de serve : l'analyse d'un paquet (pipeline.run, Grype jusqu'à son délai) a son propre
// exécuteur ; une publication, une vérification de cible ou un rafraîchissement de flux n'attend pas derrière.

let db: Db;
const clock = { now: () => new Date() };
const logger = testDeps().logger;

beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, Date.now());
});
afterEach(() => db.close());

function enqueue(id: string, kind: string): void {
  tx(db, (t) => enqueueJob(t, { id, kind, payload: {}, dedupeKey: null, runAfter: 0, createdBy: null }));
}

describe('exécuteurs de serve', () => {
  it('prend une publication pendant qu une analyse de paquet est bloquée', async () => {
    let release: () => void = () => {};
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const published: string[] = [];
    const lanes = createJobLanes({
      db,
      clock,
      logger,
      main: { [PUBLISH_JOB_KIND]: async (job) => void published.push(job.id) },
      pipeline: () => blocked,
      pipelineReady: () => true,
      rematch: async () => {},
    });
    enqueue('analyse', PIPELINE_JOB_KIND);
    lanes.pipelineJobs.start();
    await vi.waitFor(() => expect(listJobs(db, PIPELINE_JOB_KIND)[0]?.state).toBe('running'));
    enqueue('publication', PUBLISH_JOB_KIND);
    lanes.jobs.start();
    await vi.waitFor(() => expect(published).toEqual(['publication']), { timeout: 5000 });
    expect(listJobs(db, PIPELINE_JOB_KIND)[0]?.state).toBe('running');
    release();
    await vi.waitFor(() => expect(listJobs(db, PIPELINE_JOB_KIND)[0]?.state).toBe('succeeded'));
    await Promise.all([lanes.jobs.stop(), lanes.pipelineJobs.stop()]);
  });

  it('le re-matching a son propre exécuteur : une analyse de paquet bloquée ne le retarde pas', async () => {
    let release: () => void = () => {};
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const rematched: string[] = [];
    const lanes = createJobLanes({
      db,
      clock,
      logger,
      main: {},
      pipeline: () => blocked,
      pipelineReady: () => true,
      rematch: async (job) => void rematched.push(job.id),
    });
    enqueue('analyse', PIPELINE_JOB_KIND);
    lanes.pipelineJobs.start();
    await vi.waitFor(() => expect(listJobs(db, PIPELINE_JOB_KIND)[0]?.state).toBe('running'));
    enqueue('rematch', REMATCH_JOB_KIND);
    lanes.rematchJobs.start();
    await vi.waitFor(() => expect(rematched).toEqual(['rematch']), { timeout: 5000 });
    release();
    await Promise.all([lanes.jobs.stop(), lanes.pipelineJobs.stop(), lanes.rematchJobs.stop()]);
  });

  it('l exécuteur principal prend d abord les types déclarés prioritaires', async () => {
    const order: string[] = [];
    const record = async (job: { id: string }) => void order.push(job.id);
    const lanes = createJobLanes({
      db,
      clock,
      logger,
      main: { [PUBLISH_JOB_KIND]: record, 'publish.retire': record },
      pipeline: async () => {},
      pipelineReady: () => true,
      rematch: async () => {},
      priorityKinds: ['publish.retire'],
    });
    enqueue('a-publication', PUBLISH_JOB_KIND);
    enqueue('b-retrait', 'publish.retire');
    await lanes.jobs.drain();
    expect(order).toEqual(['b-retrait', 'a-publication']);
  });

  it('l exécuteur principal rejoue sans plafond les types déclarés comme tels', async () => {
    const lanes = createJobLanes({
      db,
      clock,
      logger,
      main: {
        'publish.retire': async () => {
          throw new Error('cible injoignable');
        },
      },
      pipeline: async () => {},
      pipelineReady: () => true,
      rematch: async () => {},
      unlimitedRetryKinds: ['publish.retire'],
    });
    enqueue('retrait', 'publish.retire');
    tx(db, (t) => t.prepare("UPDATE job SET attempts = 99 WHERE id = 'retrait'").run());

    await lanes.jobs.drain();

    expect(listJobs(db, 'publish.retire')[0]).toMatchObject({ state: 'queued', attempts: 100 });
  });

  it('l exécuteur de pipeline.run ne prend aucun paquet tant que l antivirus n est pas prêt (SEC-14)', async () => {
    let ready = false;
    const analysed: string[] = [];
    const lanes = createJobLanes({
      db,
      clock,
      logger,
      main: {},
      pipeline: async (job) => void analysed.push(job.id),
      pipelineReady: () => ready,
      rematch: async () => {},
    });
    enqueue('analyse', PIPELINE_JOB_KIND);
    expect(await lanes.pipelineJobs.drain()).toBe(0);
    expect(listJobs(db, PIPELINE_JOB_KIND)[0]).toMatchObject({ state: 'queued', attempts: 0 });
    ready = true;
    expect(await lanes.pipelineJobs.drain()).toBe(1);
    expect(analysed).toEqual(['analyse']);
  });

  it.each([PIPELINE_JOB_KIND, REMATCH_JOB_KIND])('l exécuteur principal ne prend jamais %s', (kind) => {
    const noop = async () => {};
    const options = { db, clock, logger, pipeline: noop, pipelineReady: () => true, rematch: noop };
    expect(() => createJobLanes({ ...options, main: { [kind]: noop } })).toThrow(kind);
  });
});
