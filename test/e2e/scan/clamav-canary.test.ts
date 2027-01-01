import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PackageFormatName } from '#domain/package.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { CANARY_SAMPLES } from '#scan/canary/samples.js';
import { ClamavCanary } from '#scan/clamav-canary.js';
import { ClamavHealth } from '#scan/clamav-health.js';
import { createClamdScanner } from '#scan/clamd.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import { testDeps } from '#test/helpers/deps.js';
import { TEST_SIGNATURES } from '#test/helpers/malware-samples.js';
import { deployedClamdLimits, startClamd } from '../support/clamd-server.js';
import type { ClamdServer } from '../support/clamd-server.types.js';

// Canari ClamAV (SEC-14) face au clamd de l'image épinglée, configuré comme deploy/clamav/clamd.conf et chargé
// de la base de test (EICAR) : le flux piégé de chaque format (tar d'un .deb et d'un .apk, cpio d'un RPM)
// revient FOUND, et le canari complet, passé par la sonde des limites et GatedMalwareScanner comme dans
// `serve`, réussit.

const MIB = 1024 * 1024;
const FORMATS: readonly PackageFormatName[] = ['deb', 'rpm', 'apk'];
let clamd: ClamdServer;

beforeAll(async () => {
  clamd = await startClamd(deployedClamdLimits());
}, 180_000);
afterAll(async () => {
  await clamd?.stop();
});

function scanner() {
  return createClamdScanner({ address: clamd.unixAddress, timeoutMs: 60_000, maxStreamBytes: 4 * MIB });
}

describe('canari ClamAV avec le vrai clamd', () => {
  it.each(FORMATS)(
    'le flux piégé de l échantillon %s revient FOUND',
    async (format) => {
      const sample = CANARY_SAMPLES[format]();
      const source = new BufferSource(sample.bytes);
      const verdicts = new Map<string, unknown>();
      for await (const stream of PACKAGE_FORMATS[format].innerStreams(source, { limits: DEFAULT_LIMITS })) {
        verdicts.set(stream.name, await scanner().scan(stream.data));
      }
      expect(verdicts.get(sample.trappedStream), await clamd.logs()).toEqual({
        status: 'found',
        signature: TEST_SIGNATURES.eicar,
      });
    },
    60_000,
  );

  it('réussit un canari complet, après la sonde des limites, par la borne de la taille éprouvée', async () => {
    const { logger, logs } = testDeps();
    const malware = scanner();
    const health = new ClamavHealth(
      malware,
      { maxStreamBytes: 4 * MIB, maxFiles: 1000, maxSignatureAgeMs: 48 * 3600 * 1000, checkIntervalMs: 60_000 },
      { now: () => new Date() },
      logger,
    );
    const canary = new ClamavCanary({
      scanner: new GatedMalwareScanner(malware, health),
      limits: health,
      intervalMs: 15 * 60_000,
      clock: { now: () => new Date() },
      logger,
    });
    try {
      await canary.run();
      expect(health.limitsVerified(), logs.text()).toBe(true);
      expect(canary.passed(), logs.text()).toBe(true);
      expect(logs.lines.filter((line) => line['event'] === 'clamav.canary.failed')).toEqual([]);
    } finally {
      await canary.stop();
      await health.stop();
    }
  }, 180_000);
});
