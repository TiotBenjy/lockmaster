import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import type { JobLanesOptions } from '#cli/commands/serve-lanes.types.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { enqueueJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import { testDeps } from '#test/helpers/deps.js';

// package.resign partage l'exécuteur de pipeline.run (docs/04 §2.5) : même condition de prise, sans plafond d'essais,
// et jamais sur l'exécuteur qui retire les paquets dangereux.

let db: Db;
let now = 1_000;
const clock = { now: () => new Date(now) };

beforeEach(() => {
  now = 1_000;
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, now);
});
afterEach(() => db.close());

function enqueue(id: string, kind: string, runAfter = 0): void {
  tx(db, (t) => enqueueJob(t, { id, kind, payload: {}, dedupeKey: null, runAfter, createdBy: null }));
}

function lanes(patch: Partial<JobLanesOptions>) {
  const noop = async () => {};
  return createJobLanes({
    db,
    clock,
    logger: testDeps().logger,
    main: {},
    pipeline: noop,
    pipelineReady: () => true,
    ...patch,
  });
}

const signerDown = async () => {
  throw new LockmasterError('SIGNER_UNAVAILABLE', 'panne');
};

describe('exécuteur de package.resign', () => {
  it('ne prend aucune re-signature tant que l antivirus n est pas prêt, sans consommer d essai', async () => {
    let ready = false;
    const resigned: string[] = [];
    const { pipelineJobs } = lanes({ pipelineReady: () => ready, resign: async (job) => void resigned.push(job.id) });
    enqueue('signature', RESIGN_JOB_KIND);
    expect(await pipelineJobs.drain()).toBe(0);
    expect(listJobs(db, RESIGN_JOB_KIND)[0]).toMatchObject({ state: 'queued', attempts: 0 });
    ready = true;
    expect(await pipelineJobs.drain()).toBe(1);
    expect(resigned).toEqual(['signature']);
  });

  it('rejoue une panne sans plafond, mais pas pipeline.run', async () => {
    const { pipelineJobs } = lanes({ resign: signerDown, pipeline: signerDown });
    enqueue('signature', RESIGN_JOB_KIND);
    enqueue('analyse', PIPELINE_JOB_KIND);
    db.prepare('UPDATE job SET attempts = 99').run();
    await pipelineJobs.drain();
    expect(listJobs(db, RESIGN_JOB_KIND)[0]).toMatchObject({ state: 'queued', attempts: 100 });
    expect(listJobs(db, PIPELINE_JOB_KIND)[0]).toMatchObject({ state: 'failed' });
  });

  it('des re-signatures en panne n empêchent pas d analyser un nouveau paquet', async () => {
    const analysed: string[] = [];
    const { pipelineJobs } = lanes({ resign: signerDown, pipeline: async (job) => void analysed.push(job.id) });
    for (const id of ['a', 'b', 'c']) enqueue(id, RESIGN_JOB_KIND);
    await pipelineJobs.drain();
    enqueue('analyse', PIPELINE_JOB_KIND, now);
    expect(await pipelineJobs.drain()).toBe(1);
    expect(analysed).toEqual(['analyse']);
  });

  it('une analyse due passe avant des re-signatures dues plus tôt', async () => {
    const order: string[] = [];
    const record = async (job: { id: string }) => void order.push(job.id);
    const { pipelineJobs } = lanes({ resign: record, pipeline: record });
    for (const id of ['a', 'b']) enqueue(id, RESIGN_JOB_KIND);
    enqueue('analyse', PIPELINE_JOB_KIND, now);
    await pipelineJobs.drain();
    expect(order).toEqual(['analyse', 'a', 'b']);
  });

  it('un échec définitif, que le job absorbe, n est jamais repris', async () => {
    let attempts = 0;
    const { pipelineJobs } = lanes({ resign: async () => void attempts++ });
    enqueue('signature', RESIGN_JOB_KIND);
    await pipelineJobs.drain();
    now += 24 * 3_600_000;
    expect(await pipelineJobs.drain()).toBe(0);
    expect(attempts).toBe(1);
  });

  it('un retrait ne l attend pas : publish.retire est sur l autre exécuteur', async () => {
    const order: string[] = [];
    const record = async (job: { id: string }) => void order.push(job.id);
    const { jobs } = lanes({ main: { 'publish.retire': record }, resign: record });
    enqueue('a-signature', RESIGN_JOB_KIND);
    enqueue('b-retrait', 'publish.retire');
    await jobs.drain();
    expect(order).toEqual(['b-retrait']);
  });

  it('refuse package.resign sur l exécuteur principal', () => {
    expect(() => lanes({ main: { [RESIGN_JOB_KIND]: async () => {} } })).toThrow(RESIGN_JOB_KIND);
  });
});
