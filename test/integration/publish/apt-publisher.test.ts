import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { publishablePackages } from '#db/repos/publication.js';
import { findRepository } from '#db/repos/repositories.js';
import { buildClientSetup } from '#domain/client-setup.js';
import { AptPublisher } from '#publish/apt/apt-publisher.js';
import { publisherFor } from '#publish/publishers.js';
import {
  type ChannelPublisherFixture,
  describeChannelPublisherContract,
} from '#test/contracts/channel-publisher.contract.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Publieur APT : contrat commun avec un vrai signataire, et chemins exacts attendus par les clients.

let signer: TestSigner;
const opened: PublishFixture[] = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
afterEach(() => {
  for (const fixture of opened.splice(0)) fixture.close();
});

async function aptFixture(): Promise<ChannelPublisherFixture> {
  const fx = await createPublishFixture(signer);
  opened.push(fx);
  await fx.addPackage('acme-outil', '1.0-1');
  const repo = findRepository(fx.db, fx.repoName);
  if (!repo?.signingKey) throw new Error('dépôt ou clé absents');
  return {
    publisher: new AptPublisher(),
    repo,
    key: repo.signingKey,
    signer: signer.client,
    packages: publishablePackages(fx.db, fx.channel().id),
  };
}

describeChannelPublisherContract(aptFixture);

describe('publieur APT', () => {
  const repo = {
    name: 'interne',
    codename: null,
    components: ['main'],
    archs: ['amd64'],
    originLabel: 'interne',
    allowedNames: [],
    signingKey: null,
  };
  const generation = { repo, channel: 'stable', number: 43 };

  it('vérifie que les fichiers sont exactement ceux que Release liste, by-hash compris', async () => {
    const { publisher, repo: published, key, signer: client, packages } = await aptFixture();
    const ref = { repo: published, channel: 'stable', number: 1 };
    const now = new Date();
    const content = await publisher.buildContent({
      generation: ref,
      packages,
      previousPackages: () => [[]],
      date: now,
      validUntil: new Date(now.getTime() + 7 * 86_400_000),
    });
    const signed = await publisher.sign({ generation: ref, keyId: key.id, files: content.files, signer: client });
    const files = new Map([...content.files, ...signed]);
    const verify = (candidate: ReadonlyMap<string, Uint8Array>, expected = ref) =>
      publisher.verifySignatures(candidate, key.publicKey, new Date(), expected);
    const invalid = { code: 'PUBLISH_STAGING_INVALID' };
    await verify(files);
    await expect(verify(files, { ...ref, channel: 'testing' })).rejects.toMatchObject(invalid);

    const index = 'main/binary-amd64/Packages';
    const missing = new Map(files);
    missing.delete(index);
    await expect(verify(missing)).rejects.toMatchObject(invalid);

    const truncated = new Map(files).set(index, (files.get(index) ?? new Uint8Array()).slice(0, -1));
    await expect(verify(truncated)).rejects.toMatchObject(invalid);

    const unlisted = new Map(files).set('main/binary-amd64/Contents', new Uint8Array([1]));
    await expect(verify(unlisted)).rejects.toMatchObject(invalid);

    // Sans son by-hash courant, un index n'est plus trouvable par apt, qui le demande par son empreinte.
    const currentHash = createHash('sha512')
      .update(files.get(index) ?? new Uint8Array())
      .digest('hex');
    const withoutByHash = new Map(files);
    expect(withoutByHash.delete(`main/binary-amd64/by-hash/SHA512/${currentHash}`)).toBe(true);
    await expect(verify(withoutByHash)).rejects.toMatchObject(invalid);

    const renamed = new Map(files).set(`main/binary-amd64/by-hash/SHA512/${'a'.repeat(128)}`, new Uint8Array([1]));
    await expect(verify(renamed)).rejects.toMatchObject(invalid);
  });

  it('publie la clé sous le nom que la configuration client désigne', async () => {
    const fx = await createPublishFixture(signer);
    opened.push(fx);
    const published = findRepository(fx.db, fx.repoName);
    if (!published?.signingKey) throw new Error('dépôt ou clé absents');
    const key = published.signingKey;
    const files = await new AptPublisher().keyFiles(published.name, key);
    const base = `keys/lockmaster-${published.name}-archive-keyring`;
    expect([...files.keys()]).toEqual([`${base}.gpg`, `${base}.asc`]);

    const setup = buildClientSetup({
      repository: { ...published, channels: ['stable'] },
      channel: 'stable',
      key,
      publicUrl: 'https://repo.example.com',
    });
    const publishedKey = files.get(`keys/${basename(setup.key.path)}`);
    expect(Buffer.from(publishedKey ?? []).toString()).toBe(setup.files[0]?.content);
  });

  it('garde les chemins publiés depuis M3', () => {
    const publisher = new AptPublisher();
    expect(publisher.generationDirectory('interne', 'stable', 43)).toBe('apt/interne/_gen/stable/000043');
    expect(publisher.links(generation)).toEqual([
      { path: 'apt/interne/dists/stable', target: '../_gen/stable/000043' },
    ]);
    expect(publisher.packagePrefix('interne')).toBe('apt/interne/pool/');
    expect(publisher.servedFiles(generation)).toEqual([
      { file: 'InRelease', publicPath: 'apt/interne/dists/stable/InRelease' },
    ]);
  });
});

describe('registre des publieurs', () => {
  it('refuse un format sans publieur', () => {
    expect(publisherFor(undefined, 'deb').format).toBe('deb');
    for (const format of ['rpm', 'apk'] as const) {
      expect(() => publisherFor(new Map(), format)).toThrow(
        expect.objectContaining({ code: 'PUBLISH_FORMAT_UNSUPPORTED' }),
      );
    }
  });
});
