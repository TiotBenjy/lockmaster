import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { findRepository } from '#db/repos/repositories.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseDeb } from '#formats/deb/format.js';
import { packageFacts } from '#pipeline/facts.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { PLAIN_CONTENT } from '#test/fixtures/policy.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Noms masqués (SEC-02) : relations du paquet visant un nom possédé par un autre dépôt, par ses motifs.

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

async function shadowsOf(provides: string): Promise<readonly string[] | null> {
  const id = await fx.addPackage('demo', '1.0');
  const { Conflicts: _c, Breaks: _b, Replaces: _r, ...control } = DEFAULT_CONTROL;
  const bytes = buildDeb({ control: { ...control, Package: 'demo', Provides: provides } });
  const parsed = await parseDeb(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
  const repo = findRepository(fx.db, fx.repoName);
  if (repo === undefined) throw new Error('dépôt absent');
  return packageFacts(fx.db, { id, repo, parsed, inventory: PLAIN_CONTENT, distroEndOfLife: false }).shadows;
}

describe('noms visés possédés par un autre dépôt', () => {
  it('rend chaque nom conforme aux motifs d un autre dépôt, et lui seul', async () => {
    await fx.createDebRepository('autre-a');
    await fx.createDebRepository('autre-b');
    expect(await shadowsOf('acme-lib, libfoo, acme-tools, macme-x')).toEqual(['acme-lib', 'acme-tools']);
  });

  it('ne compte pas les motifs du dépôt du paquet', async () => {
    expect(await shadowsOf('acme-lib, libfoo')).toEqual([]);
  });
});
