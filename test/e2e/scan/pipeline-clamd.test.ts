import { afterAll, afterEach, beforeAll, beforeEach, expect, it } from 'vitest';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findPackageById } from '#db/repos/packages.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { runPipeline } from '#pipeline/run.js';
import { createClamdScanner } from '#scan/clamd.js';
import { probeClamdLimits } from '#scan/clamd-probe.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { TEST_MARKER } from '#test/helpers/malware-samples.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';
import { startClamd } from '../support/clamd-server.js';
import type { ClamdServer } from '../support/clamd-server.types.js';

// SEC-01 de bout en bout avec le vrai clamd (base de test) : le pipeline envoie le fichier brut puis chaque
// flux interne décompressé ; un paquet propre est approuvé, un paquet dont le data.tar compressé cache le
// motif est rejeté pour malware. La sonde des limites passe avant toute analyse, comme dans `serve`.

const MIB = 1024 * 1024;
let clamd: ClamdServer;
let signer: TestSigner;
let fx: PublishFixture;
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${'01KDH0000000000000000000T1'}`);
const { Conflicts: _c, Breaks: _b, Replaces: _r, ...BASE_CONTROL } = DEFAULT_CONTROL;
const CONTROL = { ...BASE_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: '1.0' };

beforeAll(async () => {
  clamd = await startClamd();
  signer = await startTestSigner({ now: () => new Date() });
}, 180_000);
afterAll(async () => {
  await signer?.stop();
  await clamd?.stop();
});
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, { id: UPLOADER.userId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
  await fx.addPackage('acme-app', '0.9');
});
afterEach(() => fx.close());

async function pipelineOn(bytes: Uint8Array): Promise<{ id: string; outcome: unknown }> {
  async function* body(): AsyncIterable<Uint8Array> {
    yield bytes;
  }
  const { packageId } = await ingestPackage(ingestDeps(fx), {
    repoName: fx.repoName,
    body: body(),
    uploader: UPLOADER,
  });
  const malware = createClamdScanner({ address: clamd.unixAddress, timeoutMs: 30_000, maxStreamBytes: 2 * MIB });
  const limits = await probeClamdLimits(malware, { maxStreamBytes: 2 * MIB, maxFiles: 1000 });
  const verified = limits.status === 'verified' ? limits.probedBytes : 0;
  const gated = new GatedMalwareScanner(malware, { verifiedStreamBytes: () => verified, invalidate: () => {} });
  const deps = pipelineDeps(fx, { malware: gated, clamavReady: () => verified > 0 });
  return { id: packageId, outcome: await runPipeline(deps, packageId) };
}

it('approuve un paquet propre analysé par le vrai clamd', async () => {
  const { id, outcome } = await pipelineOn(buildDeb({ control: CONTROL }));
  expect(outcome).toEqual({ status: 'approved', channel: 'stable' });
  const clamav = fx.db.prepare("SELECT status, db_version FROM scan_run WHERE package_id = ? AND scanner = 'clamav'");
  expect(clamav.get(id)).toMatchObject({ status: 'pass' });
}, 60_000);

it.each(['gzip', 'zstd', 'bzip2'] as const)(
  'rejette pour malware un paquet dont le data.tar en %s cache le motif',
  async (compression) => {
    const bytes = buildDeb({
      control: CONTROL,
      dataFiles: [{ path: './usr/share/acme/piege', data: `contenu ${TEST_MARKER} piégé` }],
      dataCompression: compression,
    });
    expect(Buffer.from(bytes).includes(TEST_MARKER)).toBe(false);
    const { id, outcome } = await pipelineOn(bytes);
    expect(outcome).toEqual({ status: 'rejected', cause: 'malware' });
    expect(findPackageById(fx.db, id)).toMatchObject({ state: 'rejected', rejection: 'malware' });
  },
  60_000,
);
