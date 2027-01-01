import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { publishablePackages } from '#db/repos/publication.js';
import { findRepository } from '#db/repos/repositories.js';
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
  const repo = { name: 'interne', codename: null, components: ['main'], archs: ['amd64'], originLabel: 'interne' };
  const generation = { repo, channel: 'stable', number: 43 };

  it('garde les chemins publiés depuis M3', () => {
    const publisher = new AptPublisher();
    expect(publisher.generationDirectory('interne', 'stable', 43)).toBe('apt/interne/_gen/stable/000043');
    expect(publisher.link(generation)).toEqual({
      path: 'apt/interne/dists/stable',
      target: '../_gen/stable/000043',
    });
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
      expect(() => publisherFor(undefined, format)).toThrow(
        expect.objectContaining({ code: 'PUBLISH_FORMAT_UNSUPPORTED' }),
      );
    }
  });
});
