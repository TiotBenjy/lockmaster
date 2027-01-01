import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { RESYNC_JOB_KIND, VERIFY_JOB_KIND, verifyJobHandler } from '#publish/job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { verifyTarget } from '#publish/verify.js';
import type { HttpProbe, TargetEndpoint, VerifyDeps } from '#publish/verify.types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Vérification d'une cible (ADR-0003 étape 5) : après une publication propre, aucun écart et l'InRelease
// servi par HTTP est celui signé ; toute modification faite hors de l'application (fichier d'état, lien
// de suite, lien inattendu vers private/, zone privée, contenu servi) est signalée et auditée.

const PUBLIC_URL = 'http://depot.test/';
let signer: TestSigner;
let fx: PublishFixture;
let target: MemoryTarget;
const probed: string[] = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  target = new MemoryTarget('local');
  probed.length = 0;
  await fx.addPackage('acme-outil', '1.0-1');
  await publishChannel(fx.deps([target]), fx.repoName, 'stable');
});
afterEach(() => fx.close());

/** nginx simulé : sert les fichiers de public/ de la cible (liens suivis). */
const servingProbe: HttpProbe = {
  async get(url) {
    probed.push(url);
    return target.readPublic(new URL(url).pathname.slice(1));
  },
};

function verifyDeps(probe: HttpProbe = servingProbe): VerifyDeps {
  return {
    db: fx.db,
    transaction: (fn) => tx(fx.db, fn),
    recorder: new SqliteAuditLog(fx.db),
    clock: { now: () => new Date() },
    logger: testDeps().logger,
    stagingDir: fx.stagingDir,
    probe,
    actor: 'system',
  };
}

const endpoint: TargetEndpoint = { name: 'local', kind: 'local', publicUrl: PUBLIC_URL, verify: true };
const suiteLink = () => `apt/${fx.repoName}/dists/stable`;
const kinds = (problems: readonly { kind: string }[]) => problems.map((problem) => problem.kind);

function driftAudits(): number {
  const row = fx.db.prepare("SELECT count(*) AS n FROM audit_event WHERE action = 'publish.target.drift'").get();
  return (row as { n: number }).n;
}

describe('cible conforme', () => {
  it('ne signale rien, compare l InRelease servi et enregistre la vérification', async () => {
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(check).toEqual({ target: 'local', problems: [], verifiedChannels: 1 });
    expect(probed).toEqual([`${PUBLIC_URL}${suiteLink()}/InRelease`]);
    const verified = fx.db.prepare("SELECT verified_at FROM target_generation WHERE target = 'local'").get();
    expect((verified as { verified_at: number | null }).verified_at).not.toBeNull();
    expect(driftAudits()).toBe(0);
  });

  it('n interroge pas HTTP quand la vérification est désactivée pour la cible', async () => {
    const check = await verifyTarget(verifyDeps(), target, { ...endpoint, verify: false });
    expect(check.problems).toEqual([]);
    expect(probed).toEqual([]);
  });
});

describe('dérive', () => {
  it('signale un fichier d état modifié', async () => {
    target.state = new TextEncoder().encode('{}');
    expect(kinds((await verifyTarget(verifyDeps(), target, endpoint)).problems)).toEqual(['state']);
    expect(driftAudits()).toBe(1);
  });

  it('signale un lien de suite qui ne pointe plus vers la génération active', async () => {
    target.public.set(suiteLink(), { kind: 'link', target: '../_gen/stable/000099' });
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(kinds(check.problems)).toContain('link');
  });

  it('signale un lien posé hors de l application, y compris vers private/', async () => {
    target.public.set(`apt/${fx.repoName}/fuite`, { kind: 'link', target: '../../../private/htpasswd/x' });
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(check.problems).toContainEqual({ kind: 'unexpected-entry', path: `apt/${fx.repoName}/fuite` });
  });

  it.each(['rpm', 'apk', 'snapshots', 'keys'])('signale un lien posé dans %s/, servi par nginx', async (root) => {
    target.public.set(`${root}/fuite`, { kind: 'link', target: '../../private/htpasswd/x' });
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(check.problems).toEqual([{ kind: 'unexpected-entry', path: `${root}/fuite` }]);
  });

  it('signale une zone privée modifiée', async () => {
    target.private.set('htpasswd/intrus.htpasswd', new TextEncoder().encode('x:$6$y'));
    expect(kinds((await verifyTarget(verifyDeps(), target, endpoint)).problems)).toEqual(['private']);
  });

  it('signale un InRelease servi différent ou absent', async () => {
    const other: HttpProbe = { get: async () => new TextEncoder().encode('autre') };
    expect(kinds((await verifyTarget(verifyDeps(other), target, endpoint)).problems)).toEqual(['http']);
    const absent: HttpProbe = { get: async () => null };
    const check = await verifyTarget(verifyDeps(absent), target, endpoint);
    expect(check).toMatchObject({ verifiedChannels: 0, problems: [{ kind: 'http' }] });
  });

  it('signale encore le lien d une génération déjà activée dont la resynchronisation échoue', async () => {
    const inRelease = `apt/${fx.repoName}/_gen/stable/000001/InRelease`;
    target.public.set(inRelease, { kind: 'file', data: new TextEncoder().encode('altéré') });
    const outcome = await resyncTarget(fx.deps([target]), 'local', fx.repoName, 'stable');
    expect(outcome).toMatchObject({ status: 'failed', code: 'TARGET_DRIFT' });
    // La publication d'un autre canal réécrit le fichier d'état : lui non plus ne signale plus rien.
    await publishChannel(fx.deps([target]), fx.repoName, 'testing');
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(check.problems).toEqual([{ kind: 'unexpected-entry', path: suiteLink() }]);
  });

  it('signale une cible illisible sans lever', async () => {
    target.failNext = 'readState';
    expect(kinds((await verifyTarget(verifyDeps(), target, endpoint)).problems)).toEqual(['unavailable']);
  });

  it('rend affichable un chemin écrit par un tiers sur la cible', async () => {
    target.public.set(`apt/${fx.repoName}/a\u001b[31m`, { kind: 'link', target: 'pool' });
    const check = await verifyTarget(verifyDeps(), target, endpoint);
    expect(check.problems).toContainEqual({ kind: 'unexpected-entry', path: `apt/${fx.repoName}/a??31m` });
  });
});

describe('job de vérification', () => {
  const run = (probe: HttpProbe = servingProbe) =>
    verifyJobHandler({
      publish: fx.deps([target]),
      verify: verifyDeps(probe),
      endpoints: [endpoint],
      newId: createIdGenerator({ now: () => new Date() }, new FakeRandom('verify-job')),
    })(
      {
        id: 'job',
        kind: VERIFY_JOB_KIND,
        payload: { target: 'local' },
        state: 'running',
        attempts: 1,
        runAfter: 0,
        error: null,
        dedupeKey: null,
      },
      new AbortController().signal,
    );

  it('ne met rien en file pour une cible conforme', async () => {
    await run();
    expect(listJobs(fx.db, RESYNC_JOB_KIND)).toEqual([]);
  });

  it('met en file la resynchronisation des canaux servis après une dérive réparable', async () => {
    target.state = null;
    await run();
    const queued = listJobs(fx.db, RESYNC_JOB_KIND).map((job) => job.payload);
    expect(queued).toEqual([{ target: 'local', repo: fx.repoName, channel: 'stable' }]);
  });

  it('signale une entrée inattendue sans resynchroniser ni la supprimer', async () => {
    target.public.set(`apt/${fx.repoName}/fuite`, { kind: 'link', target: '../../../private/htpasswd/x' });
    await run();
    expect(listJobs(fx.db, RESYNC_JOB_KIND)).toEqual([]);
    expect(target.public.has(`apt/${fx.repoName}/fuite`)).toBe(true);
    expect(driftAudits()).toBe(1);
  });
});
