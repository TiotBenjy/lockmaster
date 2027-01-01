import { gunzipSync } from 'node:zlib';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { publishablePackages } from '#db/repos/publication.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { readSignedApkIndex, signedApkIndex } from '#formats/apk/index-signature.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { ApkPublisher } from '#publish/apk/apk-publisher.js';
import type { GenerationRef } from '#publish/publisher.types.js';
import { publishChannel, resyncTarget } from '#publish/service.js';
import {
  type ChannelPublisherFixture,
  describeChannelPublisherContract,
} from '#test/contracts/channel-publisher.contract.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { testDeps } from '#test/helpers/deps.js';
import { type ApkPublishFixture, createApkPublishFixture } from '#test/helpers/publish-apk.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Publieur APK : contrat commun avec un vrai signataire, chemins et index attendus par apk, génération
// refusée dès qu'un fichier n'est pas exactement ce qui a été signé.

let signer: TestSigner;
const opened: ApkPublishFixture[] = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
afterEach(() => {
  for (const fixture of opened.splice(0)) fixture.close();
});

async function apkFixture(repoName?: string): Promise<ApkPublishFixture> {
  const fixture = await createApkPublishFixture(signer, repoName);
  opened.push(fixture);
  return fixture;
}

function activeKey(fx: ApkPublishFixture) {
  const key = fx.repo().signingKey;
  if (key === null) throw new Error('clé absente');
  return key;
}

const packagesOf = (fx: ApkPublishFixture) => publishablePackages(fx.base.db, fx.channel().id);

function build(fx: ApkPublishFixture, packages: readonly PublishablePackage[] = packagesOf(fx)) {
  const generation: GenerationRef = { repo: fx.repo(), channel: 'stable', number: 1 };
  const date = new Date();
  return fx.publisher.buildContent({ generation, packages, previousPackages: () => [], date, validUntil: date });
}

async function signedFiles(fx: ApkPublishFixture): Promise<Map<string, Uint8Array>> {
  const generation = { repo: fx.repo(), channel: 'stable', number: 1 };
  const { files } = await build(fx);
  return new Map([
    ...files,
    ...(await fx.publisher.sign({ generation, keyId: activeKey(fx).id, files, signer: signer.client })),
  ]);
}

const indexText = (data: Uint8Array | undefined) => gunzipSync(data ?? new Uint8Array()).toString('utf8');

describeChannelPublisherContract(async (): Promise<ChannelPublisherFixture> => {
  const fx = await apkFixture();
  await fx.addPackage('acme-outil', '1.0-r0');
  return {
    publisher: new ApkPublisher(),
    repo: fx.repo(),
    key: activeKey(fx),
    signer: signer.client,
    packages: packagesOf(fx),
  };
});

describe('publieur APK', () => {
  const X86 = 'x86_64/APKINDEX.tar.gz';
  const ARM = 'aarch64/APKINDEX.tar.gz';

  it('publie les chemins de docs/03 §4.2, un lien vers un fichier par architecture', async () => {
    const { publisher, repo } = await apkFixture();
    const { name } = repo();
    expect(publisher.generationDirectory(name, 'stable', 43)).toBe(`apk/${name}/_gen/stable/000043`);
    expect(publisher.links({ repo: repo(), channel: 'stable', number: 43 })).toEqual(
      ['aarch64', 'x86_64'].map((arch) => ({
        path: `apk/${name}/stable/${arch}/APKINDEX.tar.gz`,
        target: `../../_gen/stable/000043/${arch}/APKINDEX.tar.gz`,
      })),
    );
  });

  it('signe chaque index sous le nom du fichier de clé que donne la configuration client', async () => {
    const fx = await apkFixture();
    const createdAt = Date.UTC(2027, 0, 1, 23, 59);
    const key = { ...activeKey(fx), createdAt, fingerprint: 'ab'.repeat(32) };
    const repo = { ...fx.repo(), signingKey: key };
    const generation = { repo, channel: 'stable', number: 1 };
    const { files } = await build(fx);
    const signed = await fx.publisher.sign({ generation, keyId: key.id, files, signer: signer.client });
    const keyFile = `lockmaster-${fx.repoName}-20270101-abababab.rsa.pub`;
    expect(signed.size).toBe(2);
    for (const index of signed.values()) {
      expect((await readSignedApkIndex(index, { limits: DEFAULT_LIMITS })).keyFile).toBe(keyFile);
    }
    expect([...(await fx.publisher.keyFiles(fx.repoName, key)).keys()]).toEqual([`keys/${keyFile}`]);
    const setup = buildClientSetup({
      repository: { ...repo, channels: ['stable'] },
      channel: 'stable',
      key,
      publicUrl: 'https://repo.example.test',
    });
    expect(setup.key.path).toBe(`/etc/apk/keys/${keyFile}`);
  });

  it('refuse un index signé sous un autre nom de clé que celui des clients, même partout le même', async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0');
    const files = await signedFiles(fx);
    const generation = { repo: fx.repo(), channel: 'stable', number: 1 };
    const verify = (candidate: ReadonlyMap<string, Uint8Array>, repo: GenerationRef['repo'] = fx.repo()) =>
      fx.publisher.verifySignatures(candidate, activeKey(fx).publicKey, new Date(), { ...generation, repo });
    await verify(files);

    const renamed = new Map<string, Uint8Array>();
    for (const [path, data] of files) {
      const signed = await readSignedApkIndex(data, { limits: DEFAULT_LIMITS });
      renamed.set(path, signedApkIndex({ ...signed, keyFile: 'autre.rsa.pub' }));
    }
    const invalid = { code: 'PUBLISH_STAGING_INVALID' };
    await expect(verify(renamed)).rejects.toMatchObject(invalid);
    await expect(verify(new Map(files).set(ARM, renamed.get(ARM) ?? new Uint8Array()))).rejects.toMatchObject(invalid);
    const withoutKey = { ...fx.repo(), signingKey: null };
    await expect(verify(files, withoutKey)).rejects.toMatchObject({ code: 'PUBLISH_KEY_UNAVAILABLE' });
  });

  it('publie un dépôt au nom le plus long que le signataire accepte', async () => {
    // L'entrée .SIGN.RSA256.<clé> est limitée à 99 caractères : le nom du dépôt y est tronqué.
    const fx = await apkFixture(`a${'b'.repeat(63)}`);
    await fx.addPackage('acme-outil', '1.0-r0');
    const target = new MemoryTarget('local');
    const deps = fx.base.deps([target], { publishers: new Map([['apk', fx.publisher]]) });
    expect((await publishChannel(deps, fx.repoName, 'stable')).targets).toMatchObject([{ status: 'active' }]);
    const keyFile = [...target.public.keys()].find((path) => path.startsWith('keys/')) ?? '';
    expect(keyFile).toMatch(/^keys\/lockmaster-ab{47}-\d{8}-[0-9a-f]{8}\.rsa\.pub$/);
    expect(`.SIGN.RSA256.${keyFile.slice('keys/'.length)}`.length).toBeLessThanOrEqual(99);
  });

  it('refuse de signer avec une autre clé que celle du dépôt, ou pour un dépôt sans clé', async () => {
    const fx = await apkFixture();
    const { files } = await build(fx);
    const keyId = activeKey(fx).id;
    const generation = { repo: fx.repo(), channel: 'stable', number: 1 };
    const unavailable = { code: 'PUBLISH_KEY_UNAVAILABLE' };
    const other = { generation, keyId: 'autre', files, signer: signer.client };
    await expect(fx.publisher.sign(other)).rejects.toMatchObject(unavailable);
    const withoutKey = { ...fx.repo(), signingKey: null };
    const keyless = { generation: { ...generation, repo: withoutKey }, keyId, files, signer: signer.client };
    await expect(fx.publisher.sign(keyless)).rejects.toMatchObject(unavailable);
  });

  it('refuse tout paquet sans motif de noms pour le dépôt', async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0');
    const repo = { ...fx.repo(), allowedNames: [] };
    const date = new Date();
    const generation = { repo, channel: 'stable', number: 1 };
    const request = { generation, packages: packagesOf(fx), previousPackages: () => [], date, validUntil: date };
    await expect(fx.publisher.buildContent(request)).rejects.toMatchObject({ code: 'PUBLISH_NAME_NOT_ALLOWED' });
  });

  it('range un paquet noarch une seule fois, dans noarch/, et le liste dans chaque architecture', async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0');
    await fx.addPackage('acme-doc', '2.0-r1', { arch: 'noarch' });
    const { entries, files } = await build(fx);
    const root = `apk/${fx.repoName}/stable`;
    expect(entries.map((entry) => entry.path)).toEqual([
      `${root}/noarch/acme-doc-2.0-r1.apk`,
      `${root}/x86_64/acme-outil-1.0-r0.apk`,
    ]);
    expect(indexText(files.get(X86)).match(/^[PA]:.*$/gm)).toEqual([
      ...['P:acme-doc', 'A:noarch'],
      ...['P:acme-outil', 'A:x86_64'],
    ]);
    expect(indexText(files.get(ARM)).match(/^[PA]:.*$/gm)).toEqual(['P:acme-doc', 'A:noarch']);
  });

  it("nomme le paquet qu'aucun index ne peut décrire, et celui dont un nom sort des motifs de la clé", async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0', { pkginfo: [['provides', 'openssl=99.0']] });
    await expect(build(fx)).rejects.toMatchObject({
      code: 'PUBLISH_NAME_NOT_ALLOWED',
      message: expect.stringMatching(/acme-outil.*openssl/),
    });
    const [pkg] = packagesOf(fx);
    if (pkg === undefined) throw new Error('paquet absent');
    const index = { format: 'apk', indexChecksum: `Q1${'A'.repeat(27)}=` };
    const metadata = JSON.stringify({ control: { size: '1', depend: 'mustard' }, index });
    await expect(build(fx, [{ ...pkg, metadata }])).rejects.toMatchObject({
      code: 'PUBLISH_METADATA_INVALID',
      message: expect.stringMatching(/acme-outil.*ustar/),
    });
    // Le dernier a été enregistré sans identifiant C:.
    for (const broken of ['[]', '{', JSON.stringify({ control: {}, index: { format: 'rpm' } }), '{"size":"1"}']) {
      await expect(build(fx, [{ ...pkg, metadata: broken }])).rejects.toMatchObject({
        code: 'PUBLISH_METADATA_INVALID',
        message: expect.stringContaining('acme-outil'),
      });
    }
  });

  it("signale les textes omis de l'index sans bloquer le canal", async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0', { pkginfo: [['pkgdesc', 'a\u2028b']] });
    const { omissions } = await build(fx);
    expect(omissions).toEqual([{ packageId: 'apk-1', fields: ['pkgdesc'] }]);
  });

  it('publie un index coûteux pour les clients, et le journalise par architecture', async () => {
    const fx = await apkFixture();
    const relations = (prefix: string) => Array.from({ length: 512 }, (_, index) => `so:${prefix}${index}`).join(' ');
    const pkginfo = [
      ['depend', relations('a')],
      ['provides', relations('p')],
    ] as const;
    for (let index = 0; index < 16; index++) await fx.addPackage(`acme-lourd${index}`, '1.0-r0', { pkginfo });
    const target = new MemoryTarget('local');
    const publish = async () => {
      const { logger, logs } = testDeps();
      const deps = fx.base.deps([target], { publishers: new Map([['apk', fx.publisher]]), logger });
      expect((await publishChannel(deps, fx.repoName, 'stable')).targets).toMatchObject([{ status: 'active' }]);
      return logs.lines.filter((line) => line['event'] === 'publish.index.slow_for_clients');
    };
    // Exactement au seuil : rien à signaler.
    expect(await publish()).toEqual([]);
    const oneMore = [
      ['depend', 'so:a'],
      ['provides', 'so:p'],
    ] as const;
    await fx.addPackage('acme-leger', '1.0-r0', { pkginfo: oneMore });
    expect(await publish()).toEqual([
      expect.objectContaining({
        repo: fx.repoName,
        channel: 'stable',
        arch: 'x86_64',
        resolutionCost: 4_194_305,
        threshold: 4_194_304,
      }),
    ]);
  });

  it('refuse une génération qui ne correspond pas exactement aux architectures du dépôt', async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0');
    const files = await signedFiles(fx);
    const generation = { repo: fx.repo(), channel: 'stable', number: 1 };
    const verify = (candidate: ReadonlyMap<string, Uint8Array>) =>
      fx.publisher.verifySignatures(candidate, activeKey(fx).publicKey, new Date(), generation);
    await verify(files);

    const x86 = files.get(X86) ?? new Uint8Array();
    const invalid = { code: 'PUBLISH_STAGING_INVALID' };
    await expect(verify(new Map([[X86, x86]]))).rejects.toMatchObject(invalid);
    await expect(verify(new Map(files).set('README', new Uint8Array([1])))).rejects.toMatchObject(invalid);
    // Index signé d'une autre architecture : la clé est la même, seuls les A: le disent.
    await expect(verify(new Map(files).set(ARM, x86))).rejects.toMatchObject(invalid);
    await expect(verify(new Map(files).set(X86, Buffer.concat([x86, Buffer.from([0])])))).rejects.toMatchObject({
      code: 'PUBLISH_SIGNATURE_INVALID',
    });
  });

  it("signale une signature invalide avant toute autre anomalie, quel que soit l'ordre des index", async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0');
    const files = await signedFiles(fx);
    const generation = { repo: fx.repo(), channel: 'stable', number: 1 };
    const indexOf = (path: string) => files.get(path) ?? new Uint8Array();
    const badlySigned = (path: string) => Buffer.concat([indexOf(path), Buffer.from([0])]);
    const verify = (arm: Uint8Array, x86: Uint8Array) =>
      fx.publisher.verifySignatures(
        new Map([
          [ARM, arm],
          [X86, x86],
        ]),
        activeKey(fx).publicKey,
        new Date(),
        generation,
      );
    expect(fx.repo().archs).toEqual(['aarch64', 'x86_64']);
    // Premier index d'une autre architecture, mais bien signé ; le second est mal signé.
    const invalid = { code: 'PUBLISH_SIGNATURE_INVALID' };
    await expect(verify(indexOf(X86), badlySigned(X86))).rejects.toMatchObject(invalid);
    const signed = await readSignedApkIndex(indexOf(ARM), { limits: DEFAULT_LIMITS });
    const renamed = signedApkIndex({ ...signed, keyFile: 'autre.rsa.pub' });
    await expect(verify(renamed, badlySigned(X86))).rejects.toMatchObject(invalid);
  });

  it('suit tout le protocole de publication, champs omis journalisés et resynchronisation comprises', async () => {
    const fx = await apkFixture();
    await fx.addPackage('acme-outil', '1.0-r0', { pkginfo: [['pkgdesc', 'a\u2028b']] });
    const target = new MemoryTarget('local');
    const late = new MemoryTarget('retard');
    late.failNext = 'prepare';
    const { logger, logs } = testDeps();
    const deps = fx.base.deps([target, late], { publishers: new Map([['apk', fx.publisher]]), logger });
    expect((await publishChannel(deps, fx.repoName, 'stable')).targets).toMatchObject([
      { status: 'active' },
      { status: 'failed' },
    ]);
    expect(logs.lines).toContainEqual(
      expect.objectContaining({ event: 'publish.index.fields_omitted', packageId: 'apk-1', fields: ['pkgdesc'] }),
    );
    const key = [...target.public.keys()].filter((path) => path.startsWith('keys/'));
    expect(key).toHaveLength(1);
    expect(await target.readPublic(`apk/${fx.repoName}/stable/x86_64/acme-outil-1.0-r0.apk`)).not.toBeNull();
    expect(await resyncTarget(deps, 'retard', fx.repoName, 'stable')).toMatchObject({ status: 'active', number: 1 });
    expect([...late.public.keys()].sort()).toEqual([...target.public.keys()].sort());
  });
});
