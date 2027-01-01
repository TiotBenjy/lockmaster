import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { publishChannel, resyncTarget } from '#publish/service.js';
import { LocalTarget } from '#publish/targets/local.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Volume d'une cible non monté (ADR-0003) : le point de montage est un dossier vide. Y publier écrirait tout le
// dépôt sur le disque de l'hôte, caché dès que le volume revient, et la base croirait la cible à jour.

let signer: TestSigner;
let fx: PublishFixture;
let root: string;
let target: LocalTarget;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  root = mkdtempSync(join(tmpdir(), 'lockmaster-unmounted-'));
  target = new LocalTarget({ name: 'local', root });
  await fx.addPackage('acme-outil', '1.0-1');
  await publishChannel(fx.deps([target]), fx.repoName, 'stable');
});
afterEach(() => {
  fx.close();
  rmSync(root, { recursive: true, force: true });
});

const unmount = () => {
  for (const name of readdirSync(root)) rmSync(join(root, name), { recursive: true });
};
const refused = { target: 'local', status: 'failed', code: 'TARGET_ZONE_MISSING' };

describe('cible déjà publiée dont le volume n est plus monté', () => {
  it('une publication échoue sans rien créer sous le point de montage', async () => {
    unmount();
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(result.targets).toMatchObject([refused]);
    expect(readdirSync(root)).toEqual([]);
  });

  it('la première publication d un autre canal échoue aussi', async () => {
    unmount();
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'testing');
    expect(result.targets).toMatchObject([refused]);
    expect(readdirSync(root)).toEqual([]);
  });

  it('une resynchronisation échoue de même', async () => {
    unmount();
    expect(await resyncTarget(fx.deps([target]), 'local', fx.repoName, 'stable')).toMatchObject(refused);
    expect(readdirSync(root)).toEqual([]);
  });

  it('ne recrée pas la seule zone manquante', async () => {
    rmSync(join(root, 'private'), { recursive: true });
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(result.targets).toMatchObject([refused]);
    expect(readdirSync(root)).not.toContain('private');
  });

  it('un disque neuf est accepté une fois les deux zones créées à la main', async () => {
    unmount();
    mkdirSync(join(root, 'public'));
    mkdirSync(join(root, 'private'));
    const result = await publishChannel(fx.deps([target]), fx.repoName, 'stable');
    expect(result.targets).toMatchObject([{ status: 'active' }]);
  });
});
