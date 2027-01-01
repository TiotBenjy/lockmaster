import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { generateOpenPgpKey } from '#crypto/openpgp.js';
import { publishablePackages } from '#db/repos/publication.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { readRepomd, repodataFileName, writeRepomd } from '#formats/rpm/repomd.js';
import type { Repomd } from '#formats/rpm/repomd.types.js';
import { createLogger } from '#log';
import { RpmPublisher } from '#publish/rpm/rpm-publisher.js';
import { rpmPublisherSources } from '#publish/rpm/sources.js';
import { publishChannel } from '#publish/service.js';
import type { PublishDeps } from '#publish/types.js';
import { describeChannelPublisherContract } from '#test/contracts/channel-publisher.contract.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { LogCapture, testConfig } from '#test/helpers/deps.js';
import {
  createRpmPublishFixture,
  type RpmPublishFixture,
  type RpmPublishOptions,
  rpmGenerators,
} from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Publieur RPM : contrat commun avec un vrai signataire, disposition lue par dnf, et publication complète d'un
// canal de paquets re-signés vers une cible en mémoire.

let signer: TestSigner;
const opened: RpmPublishFixture[] = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() }, rpmGenerators);
});
afterAll(() => signer.stop());
afterEach(() => {
  for (const fixture of opened.splice(0)) fixture.close();
});

async function open(options?: RpmPublishOptions): Promise<RpmPublishFixture> {
  const fx = await createRpmPublishFixture(signer, options);
  opened.push(fx);
  return fx;
}

const outil = { name: 'acme-outil', version: '1.0', release: '1.el9', arch: 'x86_64' };
const doc = { name: 'acme-doc', version: '1.0', release: '1.el9', arch: 'noarch' };
const outilFile = 'acme-outil-1.0-1.el9.x86_64.rpm';
/** Dossier sous Packages/ : 16 premiers caractères du sha256 du fichier publié. */
const directoryOf = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex').slice(0, 16);

async function readPackage(fx: RpmPublishFixture, target: MemoryTarget, file: string, bytes: Uint8Array) {
  const path = `rpm/${fx.repoName}/stable/x86_64/Packages/${directoryOf(bytes)}/${file}`;
  return Buffer.from((await target.readPublic(path)) ?? []);
}
const textOf = (data: Uint8Array | undefined) => Buffer.from(data ?? []).toString('utf8');
const encode = (text: string) => new TextEncoder().encode(text);

describeChannelPublisherContract(async () => {
  const fx = await open();
  await fx.addPackage(outil);
  await fx.addPackage(doc);
  return {
    publisher: fx.publisher,
    repo: fx.repo(),
    key: fx.key(),
    signer: signer.client,
    packages: publishablePackages(fx.base.db, fx.channel().id),
  };
});

describe('disposition publiée', () => {
  const repo = {
    name: 'rocky-9',
    codename: null,
    components: ['main'],
    archs: ['aarch64', 'x86_64'],
    originLabel: 'rocky-9',
    allowedNames: ['*'],
    signingKey: null,
  };
  const generation = { repo, channel: 'stable', number: 43 };
  const publisher = new RpmPublisher({ packageSource: () => undefined, isResignedByRepository: async () => false });

  it('bascule un lien repodata par architecture', () => {
    expect(publisher.generationDirectory('rocky-9', 'stable', 43)).toBe('rpm/rocky-9/_gen/stable/000043');
    expect(publisher.links(generation)).toEqual([
      { path: 'rpm/rocky-9/stable/aarch64/repodata', target: '../../_gen/stable/000043/aarch64/repodata' },
      { path: 'rpm/rocky-9/stable/x86_64/repodata', target: '../../_gen/stable/000043/x86_64/repodata' },
    ]);
    expect(publisher.packagePrefix('rocky-9')).toBe('rpm/rocky-9/');
    expect(publisher.servedFiles(generation).map(({ publicPath }) => publicPath)).toEqual([
      'rpm/rocky-9/stable/aarch64/repodata/repomd.xml',
      'rpm/rocky-9/stable/aarch64/repodata/repomd.xml.asc',
      'rpm/rocky-9/stable/x86_64/repodata/repomd.xml',
      'rpm/rocky-9/stable/x86_64/repodata/repomd.xml.asc',
    ]);
  });

  it('publie la clé sous le nom que la configuration client désigne', async () => {
    const fx = await open();
    const files = await fx.publisher.keyFiles(fx.repoName, fx.key());
    expect([...files.keys()]).toEqual([`keys/RPM-GPG-KEY-lockmaster-${fx.repoName}`]);
    const setup = buildClientSetup({
      repository: { ...fx.repo(), channels: ['stable'] },
      channel: 'stable',
      key: fx.key(),
      publicUrl: 'https://repo.example.com',
    });
    expect(textOf(files.get(`keys/${basename(setup.key.path)}`))).toBe(setup.files[0]?.content);
  });
});

describe('vérification avant bascule (G3)', () => {
  const PRIMARY = /^x86_64\/repodata\/[0-9a-f]{64}-primary\.xml\.gz$/;

  async function signedGeneration() {
    const fx = await open();
    await fx.addPackage(outil);
    await fx.addPackage(doc);
    const ref = { repo: fx.repo(), channel: 'stable', number: 1 };
    const keyId = fx.key().id;
    const now = new Date();
    const { files: content } = await fx.publisher.buildContent({
      generation: ref,
      packages: publishablePackages(fx.base.db, fx.channel().id),
      previousPackages: () => [],
      date: now,
      validUntil: now,
    });
    const sign = async (files: ReadonlyMap<string, Uint8Array>) =>
      new Map([...files, ...(await fx.publisher.sign({ generation: ref, keyId, files, signer: signer.client }))]);
    const verify = (files: ReadonlyMap<string, Uint8Array>, at = new Date()) =>
      fx.publisher.verifySignatures(files, fx.key().publicKey, at, ref);
    return { fx, content, files: await sign(content), sign, verify };
  }

  const invalid = { code: 'PUBLISH_STAGING_INVALID' };
  const badSignature = { code: 'OPENPGP_SIGNATURE_INVALID' };

  /** Génération dont le primary.xml de x86_64 est remplacé, repomd.xml réécrit pour le désigner. */
  function withPrimary(files: ReadonlyMap<string, Uint8Array>, data: Uint8Array): Map<string, Uint8Array> {
    const path = 'x86_64/repodata/repomd.xml';
    const { revision, data: described } = readRepomd(textOf(files.get(path)));
    const sha256 = createHash('sha256').update(data).digest('hex');
    const changed: Repomd = {
      revision,
      data: { ...described, primary: { ...described.primary, sha256, size: data.length } },
    };
    return new Map(files)
      .set(path, encode(writeRepomd(changed)))
      .set(`x86_64/repodata/${repodataFileName('primary', sha256)}`, data);
  }

  it('accepte la génération construite, et refuse un fichier manquant, altéré ou en trop', async () => {
    const { files, verify } = await signedGeneration();
    await verify(files);
    const primary = [...files.keys()].find((path) => PRIMARY.test(path)) ?? '';
    const without = (path: string) => new Map([...files].filter(([candidate]) => candidate !== path));
    const content = files.get(primary) ?? new Uint8Array();
    const cases: [string, Map<string, Uint8Array>][] = [
      ['primary absent', without(primary)],
      ['primary tronqué', new Map(files).set(primary, content.slice(0, -1))],
      ['repomd.xml absent', without('x86_64/repodata/repomd.xml')],
      ['signature absente', without('x86_64/repodata/repomd.xml.asc')],
      ['fichier inattendu', new Map(files).set('x86_64/repodata/modules.yaml', encode('x'))],
      ['architecture inattendue', new Map(files).set('s390x/repodata/repomd.xml', encode('x'))],
      ['ancien index au nom faux', new Map(files).set(`x86_64/repodata/${'a'.repeat(64)}-other.xml.gz`, content)],
    ];
    for (const [label, candidate] of cases) {
      await expect(verify(candidate), label).rejects.toMatchObject(invalid);
    }
  });

  it("refuse l'index d'une autre architecture, signé par la même clé", async () => {
    const { files, verify } = await signedGeneration();
    const swapped = new Map<string, Uint8Array>();
    for (const [path, data] of files) {
      const other = path.startsWith('x86_64/') ? 'aarch64' : 'x86_64';
      swapped.set(path.replace(/^[^/]+/, other), data);
    }
    await expect(verify(swapped)).rejects.toMatchObject(invalid);
  });

  it('refuse un primary.xml signé qui ne se décompresse pas', async () => {
    const { content, sign, verify } = await signedGeneration();
    const truncated = gzipSync(Buffer.alloc(100_000, 'a')).subarray(0, 40);
    await expect(verify(await sign(withPrimary(content, truncated)))).rejects.toMatchObject(invalid);
  });

  it('une signature refusée ne se cache pas derrière une autre anomalie, même dans une autre architecture', async () => {
    const { files, verify } = await signedGeneration();
    const path = 'x86_64/repodata/repomd.xml';
    const other = textOf(files.get(path)).replace(/<revision>\d/, '<revision>2');
    const damaged = new Map(files).set(path, encode(other));
    damaged.delete('aarch64/repodata/repomd.xml.asc');
    damaged.set('aarch64/repodata/inattendu', encode('x'));
    await expect(verify(damaged)).rejects.toMatchObject(badSignature);
    // Horloge fausse : refus de signature aussi, donc un job rejoué et non une génération reconstruite.
    await expect(verify(damaged, new Date(0))).rejects.toMatchObject({ code: expect.stringMatching(/^OPENPGP_/) });
  });

  it("refuse la signature d'une autre clé", async () => {
    const { files, fx } = await signedGeneration();
    const stranger = await generateOpenPgpKey({
      name: 'Autre',
      type: 'ed25519',
      date: new Date(Date.now() - 3_600_000),
      validityDays: 7,
    });
    const ref = { repo: fx.repo(), channel: 'stable', number: 1 };
    await expect(fx.publisher.verifySignatures(files, stranger.publicKey, new Date(), ref)).rejects.toMatchObject(
      badSignature,
    );
  });
});

describe("publication d'un canal RPM", () => {
  function depsOf(fx: RpmPublishFixture, target: MemoryTarget, patch: Partial<PublishDeps> = {}): PublishDeps {
    return fx.base.deps([target], { publishers: new Map([['rpm', fx.publisher]]), ...patch });
  }

  it('publie des paquets re-signés, puis garde les index encore lus par les clients', async () => {
    const fx = await open();
    const target = new MemoryTarget('local');
    const bytes = await fx.addPackage(outil);
    const docBytes = await fx.addPackage(doc);
    await publishChannel(depsOf(fx, target), fx.repoName, 'stable');

    const root = `rpm/${fx.repoName}/stable`;
    const first = `rpm/${fx.repoName}/_gen/stable/000001/x86_64/repodata`;
    expect(await target.readLink(`${root}/x86_64/repodata`)).toBe('../../_gen/stable/000001/x86_64/repodata');
    expect(await readPackage(fx, target, outilFile, bytes)).toEqual(Buffer.from(bytes));
    for (const arch of ['x86_64', 'aarch64']) {
      const file = `${arch}/Packages/${directoryOf(docBytes)}/acme-doc-1.0-1.el9.noarch.rpm`;
      expect(await target.readPublic(`${root}/${file}`)).not.toBeNull();
    }
    const before = readRepomd(textOf((await target.readPublic(`${first}/repomd.xml`)) ?? undefined));

    await fx.addPackage({ ...outil, version: '1.1' });
    const result = await publishChannel(depsOf(fx, target), fx.repoName, 'stable');
    expect(result).toMatchObject({ number: 2, targets: [{ status: 'active' }] });
    const second = `rpm/${fx.repoName}/_gen/stable/000002/x86_64/repodata`;
    const oldPrimary = repodataFileName('primary', before.data.primary.sha256);
    expect(await target.readPublic(`${second}/${oldPrimary}`)).not.toBeNull();
  });

  it('refuse un paquet qui n est pas re-signé, sans rien envoyer', async () => {
    const fx = await open();
    const target = new MemoryTarget('local');
    await fx.addPackage(outil, { withoutResign: true });
    await expect(publishChannel(depsOf(fx, target), fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_PACKAGE_NOT_RESIGNED',
      message: expect.stringContaining('acme-outil 1.0-1.el9'),
    });
    expect(await target.inventory('rpm')).toEqual([]);
    fx.setSignMode('preserve');
    const result = await publishChannel(depsOf(fx, target), fx.repoName, 'stable');
    expect(result.targets).toMatchObject([{ status: 'active' }]);
  });

  it('refuse un paquet re-signé par un autre dépôt, que ses clients refuseraient', async () => {
    const fx = await open();
    await fx.addPackage(outil, { resignedBy: await open() });
    await expect(publishChannel(depsOf(fx, new MemoryTarget('local')), fx.repoName, 'stable')).rejects.toMatchObject({
      code: 'PUBLISH_PACKAGE_NOT_RESIGNED',
      message: expect.stringContaining('acme-outil 1.0-1.el9'),
    });
  });

  it('publie deux versions qui ne diffèrent que par leur epoch, dans des dossiers distincts', async () => {
    const fx = await open();
    const target = new MemoryTarget('local');
    const files = [await fx.addPackage(outil), await fx.addPackage({ ...outil, epoch: 1 })];
    const result = await publishChannel(depsOf(fx, target), fx.repoName, 'stable');
    expect(result.targets).toMatchObject([{ status: 'active' }]);
    for (const bytes of files) expect(await readPackage(fx, target, outilFile, bytes)).toEqual(Buffer.from(bytes));
  });

  it('republie un paquet re-signé après sa publication, sans remplacer le fichier déjà servi', async () => {
    const fx = await open();
    const target = new MemoryTarget('local');
    const before = await fx.addPackage(outil);
    await publishChannel(depsOf(fx, target), fx.repoName, 'stable');
    const after = await fx.replaceFile('acme-outil', '1.0-1.el9');
    expect(Buffer.from(after).equals(before)).toBe(false);
    const result = await publishChannel(depsOf(fx, target), fx.repoName, 'stable');
    expect(result).toMatchObject({ number: 2, targets: [{ status: 'active' }] });
    for (const bytes of [before, after]) {
      expect(await readPackage(fx, target, outilFile, bytes)).toEqual(Buffer.from(bytes));
    }
  });

  it('journalise un index coûteux, et le publie', async () => {
    const fx = await open();
    await fx.addPackage(outil);
    const sources = rpmPublisherSources(fx.base);
    const publishers = new Map([['rpm' as const, new RpmPublisher({ ...sources, slowIndexBytes: 1000 })]]);
    const logs = new LogCapture();
    const logger = createLogger(testConfig().log, logs);
    const deps = depsOf(fx, new MemoryTarget('local'), { logger, publishers });
    const result = await publishChannel(deps, fx.repoName, 'stable');
    expect(result.targets).toMatchObject([{ status: 'active' }]);
    expect(logs.lines).toContainEqual(
      expect.objectContaining({
        event: 'publish.index.slow_for_clients',
        repo: fx.repoName,
        channel: 'stable',
        arch: 'x86_64',
        resolutionCost: expect.any(Number),
        threshold: 1000,
      }),
    );
  });
});
