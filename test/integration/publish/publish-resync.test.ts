import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listJobs } from '#db/repos/jobs.js';
import { createIdGenerator } from '#domain/id.js';
import { publishJobHandler, RESYNC_JOB_KIND, resyncJobHandler } from '#publish/job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Isolation des cibles et rejeu (M3) : une cible en échec n'empêche ni les autres ni le pipeline ; elle
// est resynchronisée plus tard avec la MÊME génération, relue en staging (jamais reconstruite : deux
// cibles ne servent pas deux « génération N » différentes). Un job de resynchronisation est mis en file
// pour chaque cible en échec, et échoue tant que la cible reste en panne (rejoué par la file).

let signer: TestSigner;
let fx: PublishFixture;
const ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('resync'));

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
});
afterEach(() => fx.close());

const inRelease = (number: number) => `apt/${fx.repoName}/_gen/stable/${String(number).padStart(6, '0')}/InRelease`;

function fileText(target: MemoryTarget, path: string): string {
  const node = target.public.get(path);
  if (node?.kind !== 'file') throw new Error(`absent : ${path}`);
  return new TextDecoder().decode(node.data);
}

function job(kind: string, payload: Record<string, unknown>) {
  return {
    id: 'job',
    kind,
    payload,
    state: 'running' as const,
    attempts: 1,
    runAfter: 0,
    error: null,
    dedupeKey: null,
  };
}

describe('resynchronisation d une cible', () => {
  it('renvoie la génération déjà signée sur la cible en échec, sans en construire une autre', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const healthy = new MemoryTarget('sain');
    const broken = new MemoryTarget('panne');
    broken.failNext = 'prepare';
    const deps = fx.deps([healthy, broken]);
    const result = await publishChannel(deps, fx.repoName, 'stable');
    expect(result.targets.map((outcome) => outcome.status)).toEqual(['active', 'failed']);

    const outcome = await resyncTarget(deps, 'panne', fx.repoName, 'stable');
    expect(outcome).toEqual({ target: 'panne', status: 'active', number: 1 });
    expect(fileText(broken, inRelease(1))).toBe(fileText(healthy, inRelease(1)));
    const generations = fx.db.prepare('SELECT count(*) AS n FROM generation').get();
    expect(generations).toEqual({ n: 1 });
  });

  it('refuse une cible inconnue et ne fait rien pour un canal jamais publié', async () => {
    const deps = fx.deps([new MemoryTarget('local')]);
    await expect(resyncTarget(deps, 'absente', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'TARGET_NOT_FOUND',
    });
    expect(await resyncTarget(deps, 'local', fx.repoName, 'stable')).toBeNull();
  });
});

describe('jobs de publication et de resynchronisation', () => {
  it('met en file une resynchronisation par cible en échec, une seule à la fois', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    const deps = fx.deps([new MemoryTarget('sain'), broken]);
    const payload = { repo: fx.repoName, channel: 'stable' };
    broken.failNext = 'prepare';
    await publishJobHandler(deps, ids)(job('publish', payload), new AbortController().signal);
    broken.failNext = 'prepare';
    await publishJobHandler(deps, ids)(job('publish', payload), new AbortController().signal);
    const resyncs = listJobs(fx.db, RESYNC_JOB_KIND);
    expect(resyncs).toHaveLength(1);
    expect(resyncs[0]?.payload).toEqual({ target: 'panne', repo: fx.repoName, channel: 'stable' });
  });

  it('fait échouer le job de resynchronisation tant que la cible reste en panne', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('panne');
    const deps = fx.deps([broken]);
    broken.failNext = 'prepare';
    await publishChannel(deps, fx.repoName, 'stable');
    const resync = resyncJobHandler(deps);
    const payload = { target: 'panne', repo: fx.repoName, channel: 'stable' };
    broken.failNext = 'prepare';
    await expect(resync(job(RESYNC_JOB_KIND, payload), new AbortController().signal)).rejects.toMatchObject({
      code: 'TARGET_RESYNC_FAILED',
    });
    await resync(job(RESYNC_JOB_KIND, payload), new AbortController().signal);
    expect(broken.public.has(inRelease(1))).toBe(true);
  });
});
