import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { claimJob, listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { JobRunner } from '#jobs/runner.js';
import { enqueuePublish, PUBLISH_JOB_KIND } from '#publish/job.js';
import { retirePackage } from '#publish/retire.js';
import { RETIRE_JOB_KIND, removeRetiredFiles } from '#publish/retire-job.js';
import { publishChannel } from '#publish/service.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Un retrait ne doit pas attendre derrière le délai croissant d'une publication qui échoue ou arrête le processus
// (docs/01 §4) : l'index servi citerait jusque-là un fichier supprimé.

const MINUTE = 60_000;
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
const newId = () => `urgence-${String(++counter).padStart(4, '0')}`;
const publishJob = () => listJobs(fx.db, PUBLISH_JOB_KIND).find((job) => job.state === 'queued');

function requestPublish(now: number): void {
  const request = { id: newId(), repo: fx.repoName, channel: 'stable', now, createdBy: null };
  tx(fx.db, (t) => enqueuePublish(t, request));
}

/** Arrêt brutal pendant la sixième tentative de la publication en file. */
function crashDuringSixthAttempt(now: number): void {
  fx.db.prepare('UPDATE job SET attempts = 5 WHERE kind = ?').run(PUBLISH_JOB_KIND);
  tx(fx.db, (t) => claimJob(t, [PUBLISH_JOB_KIND], now));
}

async function restart(now: number): Promise<void> {
  const noop = async () => undefined;
  const handlers = { [PUBLISH_JOB_KIND]: noop, [RETIRE_JOB_KIND]: noop };
  const clock = { now: () => new Date(now) };
  const runner = new JobRunner({ db: fx.db, clock, logger: testDeps().logger, handlers });
  runner.start();
  await runner.stop();
}

function retire(packageId: string, now: number): void {
  const deps = { recorder: new SqliteAuditLog(fx.db), newId };
  const decision = { verdict: 'block' as const, reason: 'CVE bloquante', ruleId: 'kev' };
  tx(fx.db, (t) => retirePackage(t, deps, { packageId, cause: 'cve', actor: 'system', now, decision }));
}

describe('publication demandée par un retrait', () => {
  it('ramène à une minute une publication interrompue à sa sixième tentative', async () => {
    const id = await fx.addPackage('acme-app', '1.0');
    const now = Date.now();
    requestPublish(now);
    crashDuringSixthAttempt(now);
    await restart(now);
    expect(publishJob()).toMatchObject({ attempts: 6, runAfter: now + 15 * MINUTE });
    // Une demande ordinaire garde le délai : la boucle d'arrêts reste freinée.
    requestPublish(now);
    expect(publishJob()).toMatchObject({ runAfter: now + 15 * MINUTE });

    retire(id, now);
    expect(publishJob()).toMatchObject({ attempts: 6, runAfter: now + MINUTE });
  });

  it('la ramène aussi quand le retrait est arrivé pendant la tentative interrompue', async () => {
    const id = await fx.addPackage('acme-app', '1.0');
    const deps = fx.deps([new MemoryTarget()]);
    await publishChannel(deps, fx.repoName, 'stable');
    const now = Date.now();
    requestPublish(now);
    crashDuringSixthAttempt(now);
    retire(id, now);
    await restart(now);
    expect(publishJob()).toMatchObject({ attempts: 6, runAfter: now + 15 * MINUTE });

    // Le retrait, repris le premier, avance la publication même si une cible est en panne.
    await removeRetiredFiles(deps, newId, id);
    expect(publishJob()?.runAfter).toBeLessThanOrEqual(Date.now() + MINUTE);
  });
});
