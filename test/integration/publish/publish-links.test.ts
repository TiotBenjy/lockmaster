import { mkdtempSync, readFileSync, readlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as fc from 'fast-check';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { listJobs } from '#db/repos/jobs.js';
import { removeChannelEntry } from '#db/repos/packages.js';
import { publishablePackages, setGenerationState } from '#db/repos/publication.js';
import { findRepository } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { RESYNC_JOB_KIND, resyncJobHandler, VERIFY_JOB_KIND, verifyJobHandler } from '#publish/job.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import type { PublishDeps } from '#publish/types.js';
import { verifyTarget } from '#publish/verify.js';
import type { TargetCheck, TargetEndpoint, VerifyDeps } from '#publish/verify.types.js';
import { resolvePublishedLink } from '#storage/paths.js';
import { describeChannelPublisherContract } from '#test/contracts/channel-publisher.contract.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { TwoLinkPublisher } from '#test/fakes/two-link-publisher.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Plusieurs liens par génération (ADR-0003, précision du 2027-01-01) : ils basculent l'un après l'autre.
// Une panne au milieu laisse des architectures sur l'ancienne génération ; celle-ci et la nouvelle
// restent alors servies par un lien, donc aucune des deux, ni leurs paquets, ne doit être ramassée.

let signer: TestSigner;
let fx: PublishFixture;
let target: MemoryTarget;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  target = watchedTarget();
});
afterEach(() => {
  fx.close();
  expect(removedWhileServed.splice(0)).toEqual([]);
});

const publishers: NonNullable<PublishDeps['publishers']> = new Map([['deb', new TwoLinkPublisher()]]);
/** Une seule génération conservée : le ramassage retire tout ce qu'il a le droit de retirer. */
const deps = (patch: Partial<PublishDeps> = {}) => fx.deps([target], { publishers, generationsKept: 1, ...patch });
const publish = (channel = 'stable') => publishChannel(deps(), fx.repoName, channel);
const resync = () => resyncTarget(deps(), 'local', fx.repoName, 'stable');

const linkPath = (arch: string, channel = 'stable') => `apt/${fx.repoName}/${channel}/${arch}/INDEX`;
const directory = (number: number) => `apt/${fx.repoName}/_gen/stable/00000${number}`;

/** Numéro de la génération que sert chaque architecture du canal stable. */
async function servedNumbers(): Promise<(number | null)[]> {
  const numbers: (number | null)[] = [];
  for (const arch of ['amd64', 'arm64']) {
    const link = await target.readLink(linkPath(arch));
    numbers.push(link === null ? null : Number(link.split('/').at(-3)));
  }
  return numbers;
}

/** Ce qu'un client atteint : les index désignés par les liens, et les paquets que ces index listent. */
function servedFiles(): string[] {
  const served: string[] = [];
  for (const [path, node] of target.public) {
    if (node.kind !== 'link') continue;
    const index = resolvePublishedLink(path, node.target);
    served.push(index);
    const indexNode = target.public.get(index);
    if (indexNode?.kind !== 'file') throw new Error(`lien vers une génération ramassée : ${path}`);
    const packages = new TextDecoder().decode(indexNode.data).split('#')[0] ?? '';
    served.push(...packages.split('\n').filter((line) => line !== ''));
  }
  return served;
}

/**
 * Fichiers supprimés alors qu'un lien les servait encore. Notés plutôt que levés : le publieur journalise
 * les erreurs du ramassage sans les propager, une exception passerait inaperçue.
 */
const removedWhileServed: string[] = [];

function watchedTarget(): MemoryTarget {
  const watched = new MemoryTarget('local');
  watched.beforeRemove = async (removed) => {
    for (const served of servedFiles()) {
      const isRemoved = removed.some((path) => served === path || served.startsWith(`${path}/`));
      if (isRemoved) removedWhileServed.push(served);
    }
  };
  return watched;
}

function assertAllServed(): void {
  for (const served of servedFiles()) expect(target.public.get(served)?.kind, served).toBe('file');
}

function states(): unknown {
  const query = 'SELECT number, state FROM target_generation WHERE channel_id = ? ORDER BY number';
  return fx.db.prepare(query).all(fx.channel().id);
}

let previousPackage: string | undefined;
/** Remplace le paquet du canal : l'ancien n'est plus référencé que par les générations précédentes. */
async function replacePackage(version: string): Promise<void> {
  const stale = previousPackage;
  if (stale !== undefined) tx(fx.db, (t) => removeChannelEntry(t, fx.channel().id, stale));
  previousPackage = await fx.addPackage('acme-outil', version);
}

/** Génération 1 servie partout, puis génération 2 dont le second lien n'a pas basculé. */
async function partialSwitch(): Promise<void> {
  previousPackage = undefined;
  await replacePackage('1.0-1');
  await publish();
  await replacePackage('2.0-1');
  target.brokenLink = linkPath('arm64');
  const result = await publish();
  expect(result.targets).toEqual([{ target: 'local', status: 'failed', number: 2, code: 'TARGET_UNAVAILABLE' }]);
  target.brokenLink = null;
}

describeChannelPublisherContract(async () => {
  await fx.addPackage('acme-outil', '1.0-1');
  const repo = findRepository(fx.db, fx.repoName);
  if (!repo?.signingKey) throw new Error('dépôt ou clé absents');
  return {
    publisher: new TwoLinkPublisher(),
    repo,
    key: repo.signingKey,
    signer: signer.client,
    packages: publishablePackages(fx.db, fx.channel().id),
  };
});

describe('bascule de plusieurs liens', () => {
  it('bascule tous les liens avant de rendre la génération active et de ramasser', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    await publish();
    expect(await servedNumbers()).toEqual([2, 2]);
    expect(states()).toEqual([
      { number: 1, state: 'removed' },
      { number: 2, state: 'active' },
    ]);
    assertAllServed();
  });

  it('accepte un lien vers un fichier sur une cible locale', async () => {
    const root = mkdtempSync(join(tmpdir(), 'lockmaster-links-'));
    try {
      await fx.addPackage('acme-outil', '1.0-1');
      const local = new LocalTarget({ name: 'local', root });
      await publishChannel(deps({ targets: [local] }), fx.repoName, 'stable');
      await publishChannel(deps({ targets: [local] }), fx.repoName, 'stable');
      expect(await local.inventory('rpm')).toEqual([]);
      for (const arch of ['amd64', 'arm64']) {
        const path = join(root, 'public', linkPath(arch));
        expect(readlinkSync(path)).toBe(`../../_gen/stable/000002/${arch}/INDEX`);
        expect(readFileSync(path, 'utf8')).toContain('.pkg');
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('bascule partielle', () => {
  it("garde l'ancienne génération active, et les deux générations servies avec leurs paquets", async () => {
    await partialSwitch();
    expect(await servedNumbers()).toEqual([2, 1]);
    expect(states()).toEqual([
      { number: 1, state: 'active' },
      { number: 2, state: 'failed' },
    ]);
    expect(fx.channel().currentGeneration).toBe(1);
    assertAllServed();
  });

  it('est rattrapée par la publication suivante, qui ramasse ensuite les deux générations', async () => {
    await partialSwitch();
    await replacePackage('3.0-1');
    expect((await publish()).targets[0]?.status).toBe('active');
    expect(await servedNumbers()).toEqual([3, 3]);
    expect(states()).toEqual([
      { number: 1, state: 'removed' },
      { number: 2, state: 'removed' },
      { number: 3, state: 'active' },
    ]);
    expect(target.public.has(directory(1))).toBe(false);
    expect(target.public.has(directory(2))).toBe(false);
    expect([...target.public.keys()].filter((path) => path.endsWith('.pkg'))).toHaveLength(1);
    assertAllServed();
  });

  it('est terminée par la resynchronisation, sur la même génération', async () => {
    await partialSwitch();
    expect(await resync()).toEqual({ target: 'local', status: 'active', number: 2 });
    expect(await servedNumbers()).toEqual([2, 2]);
    expect(states()).toEqual([
      { number: 1, state: 'removed' },
      { number: 2, state: 'active' },
    ]);
    expect(fx.channel().currentGeneration).toBe(2);
    assertAllServed();
  });

  it("protège les générations encore servies du ramassage d'un autre canal du dépôt", async () => {
    await partialSwitch();
    await fx.addPackage('acme-autre', '1.0-1', { channel: 'testing' });
    await publish('testing');
    await publish('testing');
    expect(await servedNumbers()).toEqual([2, 1]);
    assertAllServed();
  });

  it('ne supprime jamais un fichier servi, quelle que soit la suite de pannes et de reprises', async () => {
    const step = fc.record({
      action: fc.constantFrom('publish', 'resync', 'publish-testing'),
      failure: fc.constantFrom(null, 'amd64', 'arm64', 'putGeneration', 'remove', 'writeState'),
    });
    const run = async (steps: { action: string; failure: string | null }[]) => {
      fx.close();
      fx = await createPublishFixture(signer);
      target = watchedTarget();
      previousPackage = undefined;
      await fx.addPackage('acme-autre', '1.0-1', { channel: 'testing' });
      for (const [index, { action, failure }] of steps.entries()) {
        target.brokenLink = failure === 'amd64' || failure === 'arm64' ? linkPath(failure) : null;
        target.failNext = null;
        if (failure === 'putGeneration' || failure === 'remove' || failure === 'writeState') target.failNext = failure;
        if (action === 'publish') {
          await replacePackage(`${index + 1}.0-1`);
          await publish();
        } else if (action === 'resync') await resync();
        else await publish('testing');
        expect(removedWhileServed).toEqual([]);
        assertAllServed();
      }
      target.brokenLink = null;
      target.failNext = null;
      const last = await publish();
      expect(await servedNumbers()).toEqual([last.number, last.number]);
      assertAllServed();
    };
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 2, maxLength: 7 }), run), { numRuns: 40 });
  });
});

describe('retour à une génération plus ancienne', () => {
  it('une resynchronisation ne revient jamais à une génération antérieure à la dernière construite', async () => {
    const kept = deps({ generationsKept: 2 });
    const purge = (number: number) => tx(fx.db, (t) => setGenerationState(t, fx.channel().id, number, 'purged'));
    await fx.addPackage('acme-outil', '1.0-1');
    await publishChannel(kept, fx.repoName, 'stable');
    await publishChannel(kept, fx.repoName, 'stable');
    // Un retrait de sécurité purge la génération 2, puis la 3 : la 1 est la dernière non purgée, mais la
    // renvoyer serait un rollback silencieux (SEC-18) ; la resynchronisation demande une reconstruction.
    purge(2);
    await publishChannel(kept, fx.repoName, 'stable');
    purge(3);
    await expect(resyncTarget(kept, 'local', fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_GENERATION_STALE',
    });
    expect(await servedNumbers()).toEqual([3, 3]);
  });
});

describe('vérification de la cible', () => {
  const endpoint: TargetEndpoint = { name: 'local', kind: 'local', publicUrl: 'http://depot.test', verify: true };
  const verifyDeps = (): VerifyDeps => ({
    db: fx.db,
    transaction: (fn) => tx(fx.db, fn),
    recorder: new SqliteAuditLog(fx.db),
    clock: { now: () => new Date() },
    logger: deps().logger,
    stagingDir: fx.stagingDir,
    probe: { get: async (url) => target.readPublic(new URL(url).pathname.slice(1)) },
    actor: 'system',
    publishers,
  });
  const check = (): Promise<TargetCheck> => verifyTarget(verifyDeps(), target, endpoint);

  it('surveille la racine de chaque format inscrit, même si la cible ne l a pas encore', async () => {
    class RpmRootPublisher extends TwoLinkPublisher {
      override readonly publicRoot = 'rpm';
    }
    const registered: NonNullable<VerifyDeps['publishers']> = new Map([
      ['deb', new TwoLinkPublisher()],
      ['rpm', new RpmRootPublisher()],
    ]);
    const verify = () => verifyTarget({ ...verifyDeps(), publishers: registered }, target, endpoint);
    await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    expect((await verify()).problems).toEqual([]);

    target.public.set('rpm/fuite', { kind: 'link', target: '../../private/htpasswd/x' });
    expect((await verify()).problems).toEqual([{ kind: 'unexpected-entry', path: 'rpm/fuite' }]);
  });

  it('compare chaque fichier signé servi, et signale les liens en avance sur la génération active', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    await publish();
    expect(await check()).toEqual({ target: 'local', problems: [], verifiedChannels: 1 });
    await replacePackage('2.0-1');
    target.brokenLink = linkPath('arm64');
    await publish();
    const { problems, verifiedChannels } = await check();
    expect(problems).toEqual([
      { kind: 'link', path: linkPath('amd64') },
      { kind: 'http', path: linkPath('amd64') },
    ]);
    expect(verifiedChannels).toBe(0);
  });

  it('fait terminer une bascule partielle par la resynchronisation que demande le lien en avance', async () => {
    await partialSwitch();
    const ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('links'));
    const verifyJob = verifyJobHandler({ publish: deps(), verify: verifyDeps(), endpoints: [endpoint], newId: ids });
    const job = { id: 'job', state: 'running' as const, attempts: 1, runAfter: 0, error: null, dedupeKey: null };
    const { signal } = new AbortController();
    await verifyJob({ ...job, kind: VERIFY_JOB_KIND, payload: { target: 'local' } }, signal);
    const queued = listJobs(fx.db, RESYNC_JOB_KIND);
    expect(queued).toHaveLength(1);

    await resyncJobHandler(deps(), ids)({ ...job, kind: RESYNC_JOB_KIND, payload: queued[0]?.payload ?? {} }, signal);
    expect(await servedNumbers()).toEqual([2, 2]);
    expect((await check()).problems).toEqual([]);
  });

  it("ne prend pas pour une intrusion le lien d'une première publication restée partielle", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    target.brokenLink = linkPath('arm64');
    await publish();
    expect(await servedNumbers()).toEqual([1, null]);
    // Le fichier d'état n'est écrit qu'après une première bascule complète.
    const missingState = { kind: 'state', path: '.lockmaster-target.json' };
    expect((await check()).problems).toEqual([missingState]);

    target.public.set(linkPath('amd64'), { kind: 'link', target: '../../../../private/htpasswd/x' });
    expect((await check()).problems).toEqual([missingState, { kind: 'unexpected-entry', path: linkPath('amd64') }]);
  });
});
