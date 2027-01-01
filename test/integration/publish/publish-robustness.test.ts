import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { addChannelEntry, removeChannelEntry } from '#db/repos/packages.js';
import { poolPathConflicts } from '#db/repos/publication.js';
import { findRepository } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps, PublishResult } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Robustesse de la publication (revue de sécurité de M3) : une génération qui n'a jamais basculé ne
// garde pas indéfiniment des fichiers sur la cible ; une erreur après la bascule ne fausse pas l'état ;
// deux canaux d'un même dépôt ne suppriment pas un fichier de pool que l'autre sert ; deux paquets qui
// auraient le même chemin dans le pool sont refusés avant toute signature.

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

const poolFile = (version: string) => `apt/${fx.repoName}/pool/main/a/acme-outil/acme-outil_${version}_amd64.deb`;
const generationDir = (suite: string, number: number) =>
  `apt/${fx.repoName}/_gen/${suite}/${String(number).padStart(6, '0')}`;

function targetState(target: string, number: number, suite = 'stable'): unknown {
  const row = fx.db
    .prepare('SELECT state FROM target_generation WHERE target = ? AND number = ? AND channel_id = ?')
    .get(target, number, fx.channel(suite).id) as { state: string } | undefined;
  return row?.state;
}

function generationState(number: number): unknown {
  const row = fx.db
    .prepare('SELECT state FROM generation WHERE channel_id = ? AND number = ?')
    .get(fx.channel().id, number) as { state: string } | undefined;
  return row?.state;
}

const auditActions = () =>
  (
    fx.db.prepare("SELECT action FROM audit_event WHERE action LIKE 'publish.%' ORDER BY seq").all() as {
      action: string;
    }[]
  ).map((row) => row.action);

describe('génération en échec sur une cible', () => {
  it("est retirée de la cible à la bascule suivante : un paquet retiré du canal n'y reste pas servi", async () => {
    const oldId = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const kept = fx.deps([target], { generationsKept: 2 });
    await publishChannel(kept, fx.repoName, 'stable');
    target.failNext = 'switchLink';
    const failed = await publishChannel(kept, fx.repoName, 'stable');
    expect(failed.targets[0]?.status).toBe('failed');
    expect(target.public.has(`${generationDir('stable', 2)}/InRelease`)).toBe(true);

    tx(fx.db, (t) => removeChannelEntry(t, fx.channel().id, oldId));
    await fx.addPackage('acme-outil', '2.0-1');
    for (let round = 0; round < 3; round++) await publishChannel(kept, fx.repoName, 'stable');

    expect(target.public.has(`${generationDir('stable', 2)}/InRelease`)).toBe(false);
    expect(target.public.has(poolFile('1.0-1'))).toBe(false);
    expect(targetState('local', 2)).toBe('removed');
    expect(generationState(2)).toBe('purged');
    expect(auditActions()).toContain('publish.target.failed');
    expect(auditActions()).toContain('publish.target.collect');
    expect(auditActions()).toContain('publish.generation.purge');
  });
});

describe('erreur après la bascule', () => {
  it('laisse la génération active et actuelle, et le ramassage reprend à la publication suivante', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const kept = fx.deps([target], { generationsKept: 1 });
    await publishChannel(kept, fx.repoName, 'stable');
    target.failNext = 'remove';
    const result = await publishChannel(kept, fx.repoName, 'stable');

    expect(result.targets).toEqual([{ target: 'local', status: 'active', number: 2 }]);
    expect(targetState('local', 2)).toBe('active');
    expect(fx.channel().currentGeneration).toBe(2);
    expect(target.public.has(`${generationDir('stable', 1)}/InRelease`)).toBe(true);

    await publishChannel(kept, fx.repoName, 'stable');
    expect(target.public.has(`${generationDir('stable', 1)}/InRelease`)).toBe(false);
    expect(target.public.has(`${generationDir('stable', 2)}/InRelease`)).toBe(false);
    expect(targetState('local', 3)).toBe('active');
  });

  it("ne marque pas la génération en échec si l'écriture de l'état de la cible échoue", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    target.failNext = 'writeState';
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(result.targets[0]?.status).toBe('active');
    expect(fx.channel().currentGeneration).toBe(1);
  });
});

describe('canaux concurrents du même dépôt', () => {
  it('ne suppriment pas un fichier de pool que l autre canal vient de publier', async () => {
    const shared = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const kept = fx.deps([target], { generationsKept: 1 });
    await publishChannel(kept, fx.repoName, 'stable');
    tx(fx.db, (t) => {
      removeChannelEntry(t, fx.channel('stable').id, shared);
      addChannelEntry(t, fx.channel('testing').id, shared, null, Date.now());
    });

    let testing: Promise<PublishResult> | undefined;
    target.beforeRemove = async (paths) => {
      if (testing !== undefined || !paths.includes(poolFile('1.0-1'))) return;
      testing = publishChannel(kept, fx.repoName, 'testing');
      // Laisse à la publication de testing le temps d'aboutir si rien ne la retient.
      await Promise.race([testing, new Promise((resolve) => setTimeout(resolve, 1000))]);
    };
    await publishChannel(kept, fx.repoName, 'stable');
    const testingResult = await testing;

    expect(testingResult?.targets[0]?.status).toBe('active');
    expect(await target.readLink(`apt/${fx.repoName}/dists/testing`)).toBe('../_gen/testing/000001');
    expect(target.public.has(poolFile('1.0-1'))).toBe(true);
  });
});

describe('dépôts concurrents sur une même cible', () => {
  it("n'écrase pas la zone privée d'un dépôt devenu privé par une écriture calculée plus tôt", async () => {
    await fx.createDebRepository('autre');
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const deps = fx.deps([target]);
    await publishChannel(deps, 'autre', 'stable');
    expect(target.private.has('public-repos/autre')).toBe(true);

    let other: Promise<PublishResult> | undefined;
    target.beforeWritePrivate = async () => {
      if (other !== undefined) return;
      fx.db.prepare("UPDATE repository SET require_auth = 1 WHERE name = 'autre'").run();
      other = publishChannel(deps, 'autre', 'stable');
      // Laisse à l'autre publication le temps d'aboutir si rien ne la retient.
      await Promise.race([other, new Promise((resolve) => setTimeout(resolve, 1000))]);
    };
    await publishChannel(deps, fx.repoName, 'stable');
    await other;

    expect(target.private.has('public-repos/autre')).toBe(false);
    expect(target.private.has(`public-repos/${fx.repoName}`)).toBe(true);
  });
});

describe('chemins de pool en collision', () => {
  function countingSigner(): { signer: PublishDeps['signer']; calls: () => number } {
    let calls = 0;
    return {
      signer: {
        signApkIndex: signer.client.signApkIndex,
        signRpmRepomd: signer.client.signRpmRepomd,
        signAptRelease: (keyId, content, context) => {
          calls++;
          return signer.client.signAptRelease(keyId, content, context);
        },
      },
      calls: () => calls,
    };
  }

  it("refuse deux versions qui ne diffèrent que par l'epoch dans un canal, sans demander de signature", async () => {
    await fx.addPackage('acme-outil', '1.0');
    await fx.addPackage('acme-outil', '1:1.0', { variant: 'epoch' });
    const counting = countingSigner();
    const target = new MemoryTarget('local');
    await expect(
      publishChannel(fx.deps([target], { signer: counting.signer }), fx.repoName, 'stable'),
    ).rejects.toMatchObject({ code: 'PUBLISH_PATH_COLLISION' });
    expect(counting.calls()).toBe(0);
    expect(target.calls).toEqual([]);
  });

  it('refuse un chemin déjà publié par un autre canal du dépôt avec un autre contenu', async () => {
    await fx.addPackage('acme-outil', '1.0', { channel: 'testing' });
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target]), fx.repoName, 'testing');
    await fx.addPackage('acme-outil', '1:1.0', { variant: 'epoch' });
    const counting = countingSigner();
    await expect(
      publishChannel(fx.deps([target], { signer: counting.signer }), fx.repoName, 'stable'),
    ).rejects.toMatchObject({ code: 'PUBLISH_PATH_COLLISION' });
    expect(counting.calls()).toBe(0);
  });
});

describe('cas négatifs', () => {
  it("n'envoie ni n'indexe un paquet d'une architecture que le dépôt ne publie pas", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    await fx.addPackage('acme-bras', '1.0-1', { architecture: 'arm64' });
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect([...target.public.keys()].some((path) => path.includes('acme-bras'))).toBe(false);
    const generation = fx.db
      .prepare('SELECT package_count AS count FROM generation WHERE channel_id = ?')
      .get(fx.channel().id);
    expect(generation).toEqual({ count: 1 });
  });

  it('refuse une génération déjà présente sur la cible dont un fichier diffère (dérive)', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    await target.putGeneration(generationDir('stable', 1), new Map([['Packages', new Uint8Array([1])]]));
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(result.targets[0]).toMatchObject({ status: 'failed', code: 'TARGET_DRIFT' });
  });

  it('marque la cible en échec si un blob a été altéré (SEC-25)', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const deps = fx.deps([target]);
    const altered: PublishDeps = {
      ...deps,
      blobs: {
        ...deps.blobs,
        read: async function* (sha256: string) {
          for await (const chunk of deps.blobs.read(sha256)) {
            const copy = Uint8Array.from(chunk);
            copy[0] = (copy[0] ?? 0) ^ 0xff;
            yield copy;
          }
        },
      } as PublishDeps['blobs'],
    };
    const result = await publishChannel(altered, fx.repoName, 'stable');
    expect(result.targets[0]).toMatchObject({ status: 'failed', code: 'TARGET_CONTENT_MISMATCH' });
    expect(target.public.has(poolFile('1.0-1'))).toBe(false);
  });

  it('refuse une signature détachée qui ne couvre pas le Release, même avec un InRelease valide', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    let previous: string | undefined;
    const mixing: PublishDeps['signer'] = {
      signApkIndex: signer.client.signApkIndex,
      signRpmRepomd: signer.client.signRpmRepomd,
      signAptRelease: async (keyId, content, context) => {
        const signature = await signer.client.signAptRelease(keyId, content, context);
        const releaseGpg = previous ?? signature.releaseGpg;
        previous = signature.releaseGpg;
        return { inRelease: signature.inRelease, releaseGpg };
      },
    };
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target], { signer: mixing }), fx.repoName, 'stable');
    await fx.addPackage('acme-outil', '1.1-1');
    await expect(publishChannel(fx.deps([target], { signer: mixing }), fx.repoName, 'stable')).rejects.toThrow();
    expect(await target.readLink(`apt/${fx.repoName}/dists/stable`)).toBe('../_gen/stable/000001');
  });

  it("ne publie pas un paquet d'un autre dépôt rattaché par erreur au canal", async () => {
    fx.db
      .prepare(
        `INSERT INTO repository (id, name, format, distro, origin_label, require_auth, created_at)
         VALUES ('autre', 'autre', 'deb', 'debian-12', 'lockmaster-autre', 0, ?)`,
      )
      .run(Date.now());
    await fx.addPackage('acme-outil', '1.0-1');
    await fx.addPackage('acme-intrus', '1.0-1', { ownerRepoId: 'autre' });
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect([...target.public.keys()].some((path) => path.includes('acme-intrus'))).toBe(false);
  });

  it("garde un fichier de pool qu'un autre canal référence encore", async () => {
    const shared = await fx.addPackage('acme-outil', '1.0-1');
    tx(fx.db, (t) => addChannelEntry(t, fx.channel('testing').id, shared, null, Date.now()));
    const target = new MemoryTarget('local');
    const kept = fx.deps([target], { generationsKept: 1 });
    await publishChannel(kept, fx.repoName, 'stable');
    await publishChannel(kept, fx.repoName, 'testing');
    tx(fx.db, (t) => removeChannelEntry(t, fx.channel('stable').id, shared));
    await publishChannel(kept, fx.repoName, 'stable');
    await publishChannel(kept, fx.repoName, 'stable');
    expect(target.public.has(poolFile('1.0-1'))).toBe(true);
  });

  it('détecte une collision dans une très longue liste de chemins (au-delà de la limite de variables SQLite)', async () => {
    await fx.addPackage('acme-outil', '1.0');
    await publishChannel(fx.deps([new MemoryTarget('local')]), fx.repoName, 'stable');
    const repo = findRepository(fx.db, fx.repoName);
    if (repo === undefined) throw new Error('dépôt absent');
    const entries = Array.from({ length: 40_000 }, (_, index) => ({
      path: `apt/${fx.repoName}/pool/main/a/acme-${index}/acme-${index}_1_amd64.deb`,
      artifact: 'a'.repeat(64),
    }));
    entries.push({ path: poolFile('1.0'), artifact: 'b'.repeat(64) });
    expect(poolPathConflicts(fx.db, repo.id, entries)).toEqual([poolFile('1.0')]);
  });
});
