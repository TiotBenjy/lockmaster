import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createJobLanes } from '#cli/commands/serve-lanes.js';
import { createServeScanners } from '#cli/commands/serve-scanners.js';
import type { ServeScanners } from '#cli/commands/serve-services.types.js';
import { configSchema } from '#config/schema.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { findPackageById } from '#db/repos/packages.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { PackageFormatName } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { enqueuePipeline, runPipeline } from '#pipeline/run.js';
import { CANARY_SAMPLES } from '#scan/canary/samples.js';
import { ClamavCanary } from '#scan/clamav-canary.js';
import { ClamavHealth } from '#scan/clamav-health.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { type LogCapture, MINIMAL_CONFIG_INPUT, testConfig, testDeps } from '#test/helpers/deps.js';
import { ingestDeps, uploader } from '#test/helpers/ingest.js';
import { eicar } from '#test/helpers/malware-samples.js';
import { pipelineDeps } from '#test/helpers/pipeline.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// SEC-14 : canari ClamAV. Un échantillon piégé de chaque format (deb, rpm, apk) passe par le lecteur du
// format et par l'antivirus du pipeline ; s'il ne revient pas FOUND (clamd sans la signature, qui répond
// « OK » à tout, injoignable), l'antivirus est dégradé : non prêt (/readyz 503), aucun paquet pris par
// pipeline.run (il attend en file), aucun paquet conclu « propre ». Aucune option ne coupe le canari.

const FORMATS: readonly PackageFormatName[] = ['deb', 'rpm', 'apk'];
const EICAR = Buffer.from(eicar());
const UPLOADER = uploader('01KDH0000000000000000000DP', `token:${'01KDH0000000000000000000T1'}`);
const { Conflicts: _c, Breaks: _b, Replaces: _r, ...BASE_CONTROL } = DEFAULT_CONTROL;
const CONTROL = { ...BASE_CONTROL, Package: 'acme-app', Source: 'acme-app', Version: '1.0' };
let signer: TestSigner;
let fx: PublishFixture;
const stops: Array<() => Promise<void>> = [];

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());
beforeEach(async () => {
  fx = await createPublishFixture(signer);
  createLocalAccount(fx.db, { id: UPLOADER.userId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now: 0 });
  await fx.addPackage('acme-app', '0.9');
});
afterEach(async () => {
  for (const stop of stops.splice(0)) await stop();
  fx.close();
});

async function collect(data: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const parts: Buffer[] = [];
  for await (const chunk of data) parts.push(Buffer.from(chunk));
  return Buffer.concat(parts);
}

async function trappedContent(format: PackageFormatName): Promise<Buffer> {
  const sample = CANARY_SAMPLES[format]();
  const source = new BufferSource(sample.bytes);
  for await (const stream of PACKAGE_FORMATS[format].innerStreams(source, { limits: DEFAULT_LIMITS })) {
    const content = await collect(stream.data);
    if (stream.name === sample.trappedStream) return content;
  }
  throw new Error(`flux piégé absent (${format})`);
}

/** clamd qui trouve le fichier de test partout (sonde des limites comprise), sauf dans les flux `blind`. */
function clamd(blind: readonly Buffer[] = [], unreachableAfterProbe = false): MalwareScanner {
  let scans = 0;
  return {
    async scan(data): Promise<MalwareVerdict> {
      const content = await collect(data);
      scans++;
      // La sonde des limites fait trois analyses ; ensuite clamd tombe.
      if (unreachableAfterProbe && scans > 3) throw new LockmasterError('CLAMAV_UNAVAILABLE', 'injoignable');
      const isBlind = blind.some((stream) => stream.equals(content));
      if (!isBlind && content.includes(EICAR)) return { status: 'found', signature: 'Eicar-Test-Signature' };
      return { status: 'clean' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
}

async function startedScanners(
  malware: MalwareScanner,
): Promise<ServeScanners & { events: () => LogCapture['lines'] }> {
  const deps = testDeps(testConfig({ scanners: { clamav: { max_stream_bytes: 2 * 1024 * 1024 } } }));
  const scanners = createServeScanners(deps, { scanners: { malware, vulns: new FakeVulnScanner() } });
  scanners.start();
  stops.push(() => scanners.stop());
  const events = () => deps.logs.lines.filter((line) => String(line['event']).startsWith('clamav.canary.'));
  await vi.waitFor(() => expect(events().length).toBeGreaterThan(0), { timeout: 10_000 });
  return { ...scanners, events };
}

async function receiveClean(): Promise<string> {
  async function* body(): AsyncIterable<Uint8Array> {
    yield buildDeb({ control: CONTROL });
  }
  const result = await ingestPackage(ingestDeps(fx), { repoName: fx.repoName, body: body(), uploader: UPLOADER });
  return result.packageId;
}

describe('SEC-14 : canari ClamAV', () => {
  it.each(FORMATS)(
    'clamd aveugle au format %s : antivirus dégradé, aucun paquet pris ni conclu propre',
    async (format) => {
      const scanners = await startedScanners(clamd([await trappedContent(format)]));
      expect(scanners.events()).toEqual([expect.objectContaining({ event: 'clamav.canary.failed', format })]);
      expect(scanners.clamavReady()).toBe(false);

      const id = await receiveClean();
      const handled: string[] = [];
      const lanes = createJobLanes({
        db: fx.db,
        clock: { now: () => new Date() },
        logger: testDeps().logger,
        main: {},
        pipeline: async (job) => void handled.push(job.id),
        pipelineReady: () => scanners.clamavReady(),
      });
      tx(fx.db, (t) => enqueuePipeline(t, { id: 'job-1', packageId: id, now: 0, createdBy: null }));
      expect(await lanes.pipelineJobs.drain()).toBe(0);
      expect(handled).toEqual([]);

      const deps = pipelineDeps(fx, { malware: scanners.malware, clamavReady: () => scanners.clamavReady() });
      await expect(runPipeline(deps, id)).rejects.toMatchObject({ code: 'CLAMAV_LIMITS_UNVERIFIED' });
      expect(findPackageById(fx.db, id)?.state).toBe('error');
    },
    20_000,
  );

  it('clamd injoignable après la sonde : canari en échec pour chaque format', async () => {
    const scanners = await startedScanners(clamd([], true));
    expect(scanners.clamavReady()).toBe(false);
    const failed = scanners.events().filter((line) => line['event'] === 'clamav.canary.failed');
    expect(failed).toHaveLength(FORMATS.length);
  }, 20_000);

  it('clamd qui voit tout : antivirus prêt, le paquet propre est analysé et approuvé', async () => {
    const scanners = await startedScanners(clamd());
    expect(scanners.clamavReady()).toBe(true);
    const id = await receiveClean();
    const deps = pipelineDeps(fx, { malware: scanners.malware, clamavReady: () => scanners.clamavReady() });
    expect(await runPipeline(deps, id)).toEqual({ status: 'approved', channel: 'stable' });
  }, 20_000);

  it('base de clamd changée : le canari précédent ne vaut plus, prêt seulement après un nouveau canari', async () => {
    const malware = clamd();
    let databaseVersion = 1;
    malware.signatureVersion = async () => ({ engine: 'fake', databaseVersion, databaseDate: new Date() });
    const { logger } = testDeps();
    const options = {
      maxStreamBytes: 2 * 1024 * 1024,
      maxFiles: 100,
      maxSignatureAgeMs: 3_600_000,
      checkIntervalMs: 60_000,
    };
    const health = new ClamavHealth(malware, options, { now: () => new Date() }, logger);
    const gated = new GatedMalwareScanner(malware, health);
    const clock = { now: () => new Date() };
    const canary = new ClamavCanary({ scanner: gated, limits: health, intervalMs: 900_000, clock, logger });
    stops.push(async () => {
      await canary.stop();
      await health.stop();
    });
    await canary.run();
    expect(health.limitsVerified() && canary.passed()).toBe(true);
    databaseVersion = 2;
    await health.check();
    expect(health.limitsVerified()).toBe(true);
    expect(canary.passed()).toBe(false);
    await canary.run();
    expect(canary.passed()).toBe(true);
  }, 20_000);

  it.each(['0s', '2h', '1000d'])('aucune configuration ne coupe le canari : canary_interval = %s refusé', (value) => {
    const input = { ...MINIMAL_CONFIG_INPUT, scanners: { clamav: { canary_interval: value } } };
    expect(configSchema.safeParse(input).success).toBe(false);
  });
});
