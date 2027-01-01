import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { AuditRecorder } from '#audit/types.js';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import { claimJob, enqueueJob, listJobs } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import type { PackageState } from '#db/repos/packages.types.js';
import { tx } from '#db/tx.js';
import { failAbandonedRun } from '#pipeline/abandoned-run.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { enqueuePipeline, PIPELINE_JOB_KIND } from '#pipeline/run.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Analyse abandonnée après trop d'arrêts brutaux (docs/01 §4) : plus aucun job ne reprendra le paquet, qui resterait
// affiché « en cours d'analyse » sans fin.

const now = Date.now();
let signer: TestSigner;
let fx: PublishFixture;
beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

let counter = 0;
const newId = () => `abandon-${String(++counter).padStart(4, '0')}`;

/** Paquet dont l'analyse est arrêtée avec le processus à cet essai. */
async function crashDuringAttempt(attempt: number, state: PackageState): Promise<string> {
  const packageId = await fx.addPackage('acme-app', '1.0', { state });
  tx(fx.db, (t) => enqueuePipeline(t, { id: newId(), packageId, now, createdBy: null }));
  fx.db.prepare('UPDATE job SET attempts = ? WHERE kind = ?').run(attempt - 1, PIPELINE_JOB_KIND);
  tx(fx.db, (t) => claimJob(t, [PIPELINE_JOB_KIND], now));
  return packageId;
}

function lanes(recorder: AuditRecorder = new SqliteAuditLog(fx.db)) {
  const noop = async () => undefined;
  const clock = { now: () => new Date(now) };
  const { logger } = testDeps();
  const pipelineAbandoned = failAbandonedRun({ recorder, newId });
  return createJobLanes({
    db: fx.db,
    clock,
    logger,
    main: {},
    pipeline: noop,
    resign: noop,
    pipelineReady: () => false,
    pipelineAbandoned,
  });
}

async function restart(): Promise<void> {
  const { pipelineJobs } = lanes();
  pipelineJobs.start();
  await pipelineJobs.stop();
}

const stateOf = (packageId: string) => findPackageById(fx.db, packageId)?.state;
const job = () => listJobs(fx.db, PIPELINE_JOB_KIND)[0];

function stateAudits(): Record<string, unknown>[] {
  const rows = fx.db.prepare("SELECT details FROM audit_event WHERE action = 'pkg.state'").all();
  return (rows as { details: string }[]).map((row) => JSON.parse(row.details));
}

describe('analyse interrompue à son dernier essai', () => {
  it.each(['validating', 'scanning'] as const)('passe en error un paquet resté en %s, avec audit', async (state) => {
    const packageId = await crashDuringAttempt(50, state);
    await restart();
    expect(job()).toMatchObject({ state: 'failed', error: 'JOB_INTERRUPTED' });
    expect(stateOf(packageId)).toBe('error');
    expect(stateAudits()).toEqual([
      expect.objectContaining({ from: state, to: 'error', job: job()?.id, code: 'JOB_INTERRUPTED' }),
    ]);
  });

  it('ne touche pas au paquet tant qu il reste un essai', async () => {
    const packageId = await crashDuringAttempt(49, 'scanning');
    await restart();
    expect(job()).toMatchObject({ state: 'queued' });
    expect(stateOf(packageId)).toBe('scanning');
  });

  it('ne change pas un paquet déjà décidé', async () => {
    const packageId = await crashDuringAttempt(50, 'approved');
    await restart();
    expect(job()).toMatchObject({ state: 'failed' });
    expect(stateOf(packageId)).toBe('approved');
  });

  it('n abandonne jamais une re-signature : elle attend, et son paquet reste approuvé', async () => {
    const packageId = await fx.addPackage('acme-app', '1.0', { state: 'approved' });
    const request = { id: newId(), kind: RESIGN_JOB_KIND, payload: { packageId }, dedupeKey: `resign:${packageId}` };
    tx(fx.db, (t) => enqueueJob(t, { ...request, runAfter: now, createdBy: null }));
    fx.db.prepare('UPDATE job SET attempts = 49 WHERE kind = ?').run(RESIGN_JOB_KIND);
    tx(fx.db, (t) => claimJob(t, [RESIGN_JOB_KIND], now));
    await restart();
    const [resign] = listJobs(fx.db, RESIGN_JOB_KIND);
    expect(resign).toMatchObject({ state: 'queued', attempts: 50, runAfter: now + 15 * 60_000 });
    expect(stateOf(packageId)).toBe('approved');
  });

  it('n abandonne pas le job si l audit échoue', async () => {
    const packageId = await crashDuringAttempt(50, 'scanning');
    const broken: AuditRecorder = {
      record: () => {
        throw new Error('audit indisponible');
      },
    };
    expect(() => lanes(broken).pipelineJobs.start()).toThrow('audit indisponible');
    expect(job()).toMatchObject({ state: 'running' });
    expect(stateOf(packageId)).toBe('scanning');
  });
});
