import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { listJobs } from '#db/repos/jobs.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';
import { insertFormatRepository } from '#test/helpers/format-repository.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Les formats rpm et apk ont un publieur, mais leur réception reste fermée tant que l'artefact re-signé n'est pas
// analysé (SEC-25) : un paquet reçu serait publié sans ce contrôle (invariant 1).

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

describe("upload d'un format dont la réception est fermée", () => {
  it.each([
    ['rpm', () => buildRpm({ name: 'acme-app' })],
    ['apk', () => buildApk()],
  ] as const)('refuse un paquet %s valide, sans lire son contenu ni rien enregistrer', async (format, makePackage) => {
    const repo = insertFormatRepository(fx.db, format, ['*']);
    let isBodyRead = false;
    const body = (async function* () {
      isBodyRead = true;
      yield makePackage();
    })();
    const input = { repoName: repo.name, body, uploader: uploader('compte-ci', 'compte-ci') };
    await expect(ingestPackage(ingestDeps(fx), input)).rejects.toMatchObject({ code: 'PKG_FORMAT_UNSUPPORTED' });
    expect(isBodyRead).toBe(false);
    expect(fx.db.prepare('SELECT 1 FROM package_version').all()).toEqual([]);
    expect(fx.db.prepare('SELECT 1 FROM artifact').all()).toEqual([]);
    expect(listJobs(fx.db, 'pipeline.run')).toEqual([]);
  });
});
