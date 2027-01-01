import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { verifyClearsigned } from '#crypto/openpgp.js';
import { removeChannelEntry } from '#db/repos/packages.js';
import { findRepository } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { keyringPaths } from '#publish/apt/apt-publisher.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Publication d'un canal APT (ADR-0003) : génération construite une fois, signée par le signataire,
// vérifiée avec la clé publique du dépôt, puis envoyée sur chaque cible (paquets, génération, clés,
// zone privée, bascule du lien, état), avec ramassage au-delà des K générations conservées. Une cible
// en échec n'empêche pas les autres ; seuls les paquets `approved` sont publiés.

const decoder = new TextDecoder();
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

function signingKey(): string {
  return findRepository(fx.db, fx.repoName)?.signingKey?.publicKey ?? '';
}

function publicText(target: MemoryTarget, path: string): string {
  const node = target.public.get(path);
  if (node?.kind !== 'file') throw new Error(`fichier absent sur la cible : ${path}`);
  return decoder.decode(node.data);
}

const auditActions = () =>
  (
    fx.db.prepare("SELECT action FROM audit_event WHERE action LIKE 'publish.%' ORDER BY seq").all() as {
      action: string;
    }[]
  ).map((row) => row.action);

describe('publishChannel', () => {
  it('publie paquets, génération signée, lien, clés, marqueur public et état sur la cible', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');

    expect(result.targets).toEqual([{ target: 'local', status: 'active', number: 1 }]);
    const prefix = `apt/${fx.repoName}`;
    expect(target.public.get(`${prefix}/pool/main/a/acme-outil/acme-outil_1.0-1_amd64.deb`)?.kind).toBe('file');
    expect(await target.readLink(`${prefix}/dists/stable`)).toBe('../_gen/stable/000001');
    const inRelease = publicText(target, `${prefix}/_gen/stable/000001/InRelease`);
    const signed = await verifyClearsigned(signingKey(), inRelease, new Date());
    expect(signed).toBe(publicText(target, `${prefix}/_gen/stable/000001/Release`));
    expect(publicText(target, `${prefix}/_gen/stable/000001/main/binary-amd64/Packages`)).toContain(
      'Package: acme-outil',
    );
    expect(publicText(target, keyringPaths(fx.repoName).armored)).toBe(signingKey());
    expect(target.private.has(`public-repos/${fx.repoName}`)).toBe(true);
    expect(JSON.parse(decoder.decode(target.state ?? new Uint8Array()))).toEqual({
      format: 1,
      target: 'local',
      generations: { [`${fx.repoName}/stable`]: 1 },
    });
    expect(auditActions()).toEqual(['publish.generation.build', 'publish.target.switch', 'publish.channel.activate']);
    expect(fx.channel().currentGeneration).toBe(1);
  });

  it('publie un dépôt au nom le plus long (64 caractères)', async () => {
    const name = `a${'b'.repeat(63)}`;
    await fx.createDebRepository(name);
    const target = new MemoryTarget('local');
    const result = await publishChannel(fx.deps([target]), name, 'stable');
    expect(result.targets).toEqual([{ target: 'local', status: 'active', number: 1 }]);
    expect(target.public.has(keyringPaths(name).armored)).toBe(true);
  });

  it('ne publie que les paquets approved', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    await fx.addPackage('acme-attente', '1.0-1', { state: 'pending_review' });
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    const packages = publicText(target, `apt/${fx.repoName}/_gen/stable/000001/main/binary-amd64/Packages`);
    expect(packages).toContain('acme-outil');
    expect(packages).not.toContain('acme-attente');
    expect([...target.public.keys()].some((path) => path.includes('acme-attente'))).toBe(false);
  });

  it('bascule vers la génération suivante et garde les index précédents en by-hash', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    const firstIndex = publicText(target, `apt/${fx.repoName}/_gen/stable/000001/main/binary-amd64/Packages`);
    await fx.addPackage('acme-outil', '1.1-1');
    await publishChannel(fx.deps([target]), fx.repoName, 'stable');

    expect(await target.readLink(`apt/${fx.repoName}/dists/stable`)).toBe('../_gen/stable/000002');
    const digest = createHash('sha512').update(firstIndex).digest('hex');
    const byHashPath = `apt/${fx.repoName}/_gen/stable/000002/main/binary-amd64/by-hash/SHA512/${digest}`;
    expect(publicText(target, byHashPath)).toBe(firstIndex);
  });

  it("isole une cible en échec : l'autre bascule, l'échec est enregistré, la suivante rattrape", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const broken = new MemoryTarget('distante');
    const healthy = new MemoryTarget('local');
    broken.failNext = 'putGeneration';
    const result = await publishChannel(fx.deps([broken, healthy]), fx.repoName, 'stable');

    expect(result.targets).toEqual([
      { target: 'distante', status: 'failed', number: 1, code: 'TARGET_UNAVAILABLE' },
      { target: 'local', status: 'active', number: 1 },
    ]);
    const failed = fx.db.prepare("SELECT state, error FROM target_generation WHERE target = 'distante'").get();
    expect(failed).toEqual({ state: 'failed', error: 'TARGET_UNAVAILABLE' });
    expect(fx.channel().currentGeneration).toBe(1);

    const retry = await publishChannel(fx.deps([broken, healthy]), fx.repoName, 'stable');
    expect(retry.targets.map((outcome) => outcome.status)).toEqual(['active', 'active']);
    expect(await broken.readLink(`apt/${fx.repoName}/dists/stable`)).toBe('../_gen/stable/000002');
  });

  it('ramasse au-delà des K générations : dossiers, fichiers de paquets, base et staging', async () => {
    const oldId = await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    const kept = fx.deps([target], { generationsKept: 2 });
    await publishChannel(kept, fx.repoName, 'stable');
    tx(fx.db, (t) => removeChannelEntry(t, fx.channel().id, oldId));
    await fx.addPackage('acme-outil', '2.0-1');
    await publishChannel(kept, fx.repoName, 'stable');
    await publishChannel(kept, fx.repoName, 'stable');

    const prefix = `apt/${fx.repoName}`;
    expect(target.public.has(`${prefix}/_gen/stable/000001/InRelease`)).toBe(false);
    expect(target.public.has(`${prefix}/_gen/stable/000002/InRelease`)).toBe(true);
    expect(target.public.has(`${prefix}/pool/main/a/acme-outil/acme-outil_1.0-1_amd64.deb`)).toBe(false);
    expect(target.public.has(`${prefix}/pool/main/a/acme-outil/acme-outil_2.0-1_amd64.deb`)).toBe(true);
    const states = fx.db.prepare('SELECT number, state FROM generation ORDER BY number').all();
    expect(states).toEqual([
      { number: 1, state: 'purged' },
      { number: 2, state: 'retained' },
      { number: 3, state: 'active' },
    ]);
    expect(existsSync(join(fx.stagingDir, `${prefix}/_gen/stable/000001`))).toBe(false);
    expect(existsSync(join(fx.stagingDir, `${prefix}/_gen/stable/000003`))).toBe(true);
  });

  it('refuse une signature qui ne couvre pas le Release construit, sans rien envoyer ni enregistrer', async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    const target = new MemoryTarget('local');
    let previous: { inRelease: string; releaseGpg: string } | undefined;
    const replaying: PublishDeps['signer'] = {
      signApkIndex: signer.client.signApkIndex,
      signRpmRepomd: signer.client.signRpmRepomd,
      signAptRelease: async (keyId, content, signContext) => {
        const signature = await signer.client.signAptRelease(keyId, content, signContext);
        const replayed = previous ?? signature;
        previous = signature;
        return replayed;
      },
    };
    await publishChannel(fx.deps([target], { signer: replaying }), fx.repoName, 'stable');
    await fx.addPackage('acme-outil', '1.1-1');
    await expect(publishChannel(fx.deps([target], { signer: replaying }), fx.repoName, 'stable')).rejects.toMatchObject(
      {
        code: 'PUBLISH_SIGNATURE_INVALID',
      },
    );
    expect(await target.readLink(`apt/${fx.repoName}/dists/stable`)).toBe('../_gen/stable/000001');
    expect(fx.db.prepare('SELECT count(*) AS n FROM generation').get()).toEqual({ n: 1 });
  });

  it("vérifie la signature à l'heure qui suit sa création, pas à celle du début de la construction", async () => {
    await fx.addPackage('acme-outil', '1.0-1');
    let readings = 0;
    const lateFirstReading = {
      now: () => {
        readings++;
        if (readings === 1) return new Date(Date.now() - 2_000);
        return new Date();
      },
    };
    const result = await publishChannel(
      fx.deps([new MemoryTarget('local')], { clock: lateFirstReading }),
      fx.repoName,
      'stable',
    );
    expect(result.targets[0]?.status).toBe('active');
  });

  it('refuse de publier sans cible ou pour un canal inconnu', async () => {
    await expect(publishChannel(fx.deps([]), fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_NO_TARGET',
    });
    await expect(publishChannel(fx.deps([new MemoryTarget()]), fx.repoName, 'absent')).rejects.toMatchObject({
      code: 'CHANNEL_NOT_FOUND',
    });
    await expect(publishChannel(fx.deps([new MemoryTarget()]), 'inconnu', 'stable')).rejects.toMatchObject({
      code: 'REPO_NOT_FOUND',
    });
  });
});
