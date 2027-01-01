import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { enqueueJob } from '#db/repos/jobs.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { INDEX_COST_JOB_KIND } from '#pipeline/index-cost-job.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import { testDeps } from '#test/helpers/deps.js';

// Partage de l'exécuteur du pipeline (docs/04 §2.5), en temps simulé : un flot d'envois n'empêche pas un correctif RPM
// approuvé d'être re-signé, et des re-signatures en panne ne retardent pas les analyses.

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const ANALYSIS_MS = 30 * SECOND;
const RESIGN_MS = 40 * SECOND;

let db: Db;
let now: number;
beforeEach(() => {
  now = 0;
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, 1);
});
afterEach(() => db.close());

let counter = 0;
function enqueue(kind: string, runAfter: number): void {
  const id = `job-${String(++counter).padStart(6, '0')}`;
  tx(db, (t) => enqueueJob(t, { id, kind, payload: {}, dedupeKey: null, runAfter, createdBy: null }));
}

interface Turn {
  readonly kind: string;
  /** Attente depuis que le job était dû. */
  readonly waitedMs: number;
}

/** Exécute les jobs dus jusqu'à `until` ; rend les tours dans l'ordre. Chaque job fait avancer l'horloge. */
async function simulate(until: number, { isSignerDown = false } = {}): Promise<Turn[]> {
  const turns: Turn[] = [];
  const spend = (durationMs: number) => async (job: JobRecord) => {
    turns.push({ kind: job.kind, waitedMs: now - job.runAfter });
    now += durationMs;
    if (job.kind === RESIGN_JOB_KIND && isSignerDown) throw new LockmasterError('SIGNER_UNAVAILABLE', 'panne');
  };
  const { pipelineJobs } = createJobLanes({
    db,
    clock: { now: () => new Date(now) },
    logger: testDeps().logger,
    main: {},
    pipeline: spend(ANALYSIS_MS),
    resign: spend(RESIGN_MS),
    indexCosts: spend(SECOND),
    pipelineReady: () => now < until,
  });
  while (now < until) {
    const processed = await pipelineJobs.drain();
    if (processed === 0) now += SECOND;
  }
  return turns;
}

const waits = (turns: readonly Turn[], kind: string) =>
  turns.filter((turn) => turn.kind === kind).map((turn) => turn.waitedMs);

describe('exécuteur du pipeline', () => {
  it('re-signe un paquet approuvé pendant un flot d envois qui sature l exécuteur', async () => {
    // Un envoi toutes les 20 s, pour des analyses de 30 s : la file ne se vide jamais.
    for (let at = 0; at < 8 * HOUR; at += 20 * SECOND) enqueue(PIPELINE_JOB_KIND, at);
    for (let at = HOUR; at < 8 * HOUR; at += HOUR) enqueue(RESIGN_JOB_KIND, at);
    const turns = await simulate(8 * HOUR);
    expect(waits(turns, RESIGN_JOB_KIND)).toHaveLength(7);
    expect(Math.max(...waits(turns, RESIGN_JOB_KIND))).toBeLessThanOrEqual(5 * ANALYSIS_MS);
  });

  it('un recalcul qui n a plus sa priorité garde aussi son tour', async () => {
    for (let at = 0; at < HOUR; at += 20 * SECOND) enqueue(PIPELINE_JOB_KIND, at);
    enqueue(INDEX_COST_JOB_KIND, 0);
    db.prepare('UPDATE job SET attempts = 5 WHERE kind = ?').run(INDEX_COST_JOB_KIND);
    const turns = await simulate(HOUR);
    expect(waits(turns, INDEX_COST_JOB_KIND)).toHaveLength(1);
  });

  it('des re-signatures en panne ne retardent une analyse que de l une d elles', async () => {
    for (let index = 0; index < 200; index++) enqueue(RESIGN_JOB_KIND, 0);
    // Un envoi toutes les 2 min : l'exécuteur a le temps de chacun, et passe le reste à rejouer les pannes.
    for (let at = 0; at < 8 * HOUR; at += 2 * MINUTE) enqueue(PIPELINE_JOB_KIND, at);
    const turns = await simulate(8 * HOUR, { isSignerDown: true });
    expect(waits(turns, RESIGN_JOB_KIND).length).toBeGreaterThan(200);
    expect(Math.max(...waits(turns, PIPELINE_JOB_KIND))).toBeLessThanOrEqual(RESIGN_MS);
  });

  it('pendant un lot d envois, elles prennent un tour sur cinq au plus', async () => {
    for (let index = 0; index < 200; index++) enqueue(RESIGN_JOB_KIND, 0);
    for (let index = 0; index < 100; index++) enqueue(PIPELINE_JOB_KIND, 0);
    const turns = await simulate(2 * HOUR, { isSignerDown: true });
    const lastAnalysis = turns.findLastIndex((turn) => turn.kind === PIPELINE_JOB_KIND);
    expect(lastAnalysis + 1).toBeLessThanOrEqual(125);
  });
});
