import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { qb, run } from '#db/query.js';
import { publishablePackages } from '#db/repos/publication.js';
import { tx } from '#db/tx.js';
import type { KeyState } from '#domain/signing-key.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { rpmPublisherSources } from '#publish/rpm/sources.js';
import { createRpmPublishFixture, type RpmPublishFixture, rpmGenerators } from '#test/helpers/publish-rpm.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// « Ce paquet est-il re-signé par ce dépôt ? » : `derived_from` ne le dit pas, il est commun à tous les dépôts.

let signer: TestSigner;
const opened: RpmPublishFixture[] = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() }, rpmGenerators);
});
afterAll(() => signer.stop());
afterEach(() => {
  for (const fixture of opened.splice(0)) fixture.close();
});

async function open(): Promise<RpmPublishFixture> {
  const fx = await createRpmPublishFixture(signer);
  opened.push(fx);
  return fx;
}

const outil = { name: 'acme-outil', version: '1.0', release: '1.el9', arch: 'x86_64' };

async function isResigned(fx: RpmPublishFixture): Promise<boolean> {
  const [pkg] = publishablePackages(fx.base.db, fx.channel().id);
  return (await rpmPublisherSources(fx.base).resignedHeader(pkg?.id ?? '')) !== undefined;
}

describe('paquet re-signé par son dépôt', () => {
  // Pendant une rotation, les clients ont les deux clés (docs/03 §5) : les paquets déjà signés restent valables.
  it.each<[KeyState, boolean]>([
    ['active', true],
    ['rotating_out', true],
    ['retired', false],
  ])('clé du dépôt %s : %s', async (state, expected) => {
    const fx = await open();
    await fx.addPackage(outil);
    const { db } = fx.base;
    tx(db, (t) => run(t, qb.updateTable('signing_key').set({ state }).where('id', '=', fx.key().id)));
    expect(await isResigned(fx)).toBe(expected);
  });

  it("refuse un paquet re-signé par un autre dépôt, même s'il a un original connu", async () => {
    const fx = await open();
    await fx.addPackage(outil, { resignedBy: await open() });
    expect(await isResigned(fx)).toBe(false);
  });

  it("refuse un paquet reçu tel quel, même signé par la clé du dépôt : rien ne dit qu'il a été re-signé ici", async () => {
    const fx = await open();
    await fx.addPackage(outil, { withoutResign: true });
    expect(await isResigned(fx)).toBe(false);
    const again = await open();
    await again.addPackage(await again.resign(await fx.addPackage({ ...outil, version: '2.0' })), {
      withoutResign: true,
    });
    expect(await isResigned(again)).toBe(false);
  });

  it("rend la position de l'en-tête principal dans le fichier re-signé", async () => {
    const fx = await open();
    const { headerRange } = await rpmFormat.parse(new BufferSource(await fx.addPackage(outil)), {
      limits: DEFAULT_LIMITS,
    });
    const { id } = fx.findPublished('acme-outil', '1.0-1.el9');
    expect(headerRange).toBeDefined();
    expect(await rpmPublisherSources(fx.base).resignedHeader(id)).toEqual(headerRange);
  });

  it('répond non pour un paquet absent', async () => {
    const fx = await open();
    expect(await rpmPublisherSources(fx.base).resignedHeader('absent')).toBeUndefined();
  });
});
