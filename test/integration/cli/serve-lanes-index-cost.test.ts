import { afterEach, beforeEach, expect, it } from 'vitest';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { enqueueIndexCosts, INDEX_COST_JOB_KIND } from '#pipeline/index-cost-job.js';
import { testDeps } from '#test/helpers/deps.js';

// Recalcul des coûts d'index (docs/04 §3.1) : il relit des archives dans les workers d'analyse, donc sur l'exécuteur du
// pipeline, et jamais sur celui qui retire les paquets dangereux.

let db: Db;
const clock = { now: () => new Date(1000) };
const noop = async () => {};
beforeEach(() => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 1);
});
afterEach(() => db.close());

it('recalcule sur l exécuteur du pipeline, une seule fois par dépôt', async () => {
  const handled: unknown[] = [];
  const { jobs, pipelineJobs } = createJobLanes({
    db,
    clock,
    logger: testDeps().logger,
    main: {},
    pipeline: noop,
    pipelineReady: () => true,
    indexCosts: async (job) => void handled.push(job.payload),
  });
  for (const id of ['a', 'b']) {
    tx(db, (t) => enqueueIndexCosts(t, { id, repoId: 'depot', now: 0, createdBy: null }));
  }
  expect(listJobs(db, INDEX_COST_JOB_KIND)).toHaveLength(1);
  expect(await jobs.drain()).toBe(0);
  expect(await pipelineJobs.drain()).toBe(1);
  expect(handled).toEqual([{ repoId: 'depot' }]);
});

it('refuse ce type de job sur l exécuteur principal', () => {
  const main = { [INDEX_COST_JOB_KIND]: noop };
  const options = { db, clock, logger: testDeps().logger, main, pipeline: noop, pipelineReady: () => true };
  expect(() => createJobLanes(options)).toThrow(INDEX_COST_JOB_KIND);
});
