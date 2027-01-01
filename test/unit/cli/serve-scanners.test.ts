import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServeScanners, grypeScannerOptions } from '#cli/commands/serve-scanners.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import { currentDatabaseDir } from '#scan/grype-database.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { FakeVulnScanner } from '#test/fakes/vuln-scanner.js';
import { testConfig, testDeps } from '#test/helpers/deps.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Le client d'analyse de serve lit la base installée (lien `current` basculé par grype.db_update), jamais la
// racine de scanners.grype.db_dir où vivent les générations et les fichiers temporaires.

describe('client Grype de serve', () => {
  it('analyse avec la base installée, sous le lien current de db_dir', () => {
    const deps = testDeps(testConfig({ scanners: { grype: { db_dir: '/var/lib/lockmaster/grype-db' } } }));
    const options = grypeScannerOptions(deps);
    expect(options.dbDir).toBe(currentDatabaseDir('/var/lib/lockmaster/grype-db'));
    expect(options.dbDir).not.toBe('/var/lib/lockmaster/grype-db');
    expect(options.workDir).toBe(join(deps.config.server.data_dir, 'tmp'));
  });

  it('le pipeline passe par la borne de la taille éprouvée, pas par clamd directement', () => {
    const deps = testDeps();
    const scanners = createServeScanners(deps, {
      scanners: { malware: new FakeMalwareScanner(), vulns: new FakeVulnScanner() },
    });
    expect(scanners.malware).toBeInstanceOf(GatedMalwareScanner);
  });
});

const EICAR = Buffer.from(eicar());
const CPIO_MAGIC = Buffer.from('070701', 'latin1');

/** clamd qui trouve le fichier de test partout (sondes et canari), sauf, au choix, dans une archive cpio. */
function fakeClamd(options: { blindToCpio?: boolean; detects?: boolean } = {}): MalwareScanner {
  return {
    async scan(data): Promise<MalwareVerdict> {
      const parts: Buffer[] = [];
      for await (const chunk of data) parts.push(Buffer.from(chunk));
      const content = Buffer.concat(parts);
      const isBlind = options.blindToCpio === true && content.subarray(0, 6).equals(CPIO_MAGIC);
      const detects = options.detects !== false && !isBlind && content.includes(EICAR);
      if (detects) return { status: 'found', signature: 'Eicar-Test-Signature' };
      return { status: 'clean' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
}

describe('antivirus de serve : sonde des limites et canari (SEC-14)', () => {
  const stops: Array<() => Promise<void>> = [];
  afterEach(async () => {
    for (const stop of stops.splice(0)) await stop();
  });

  function started(malware: MalwareScanner) {
    const deps = testDeps(testConfig({ scanners: { clamav: { max_stream_bytes: 2 * 1024 * 1024 } } }));
    const scanners = createServeScanners(deps, { scanners: { malware, vulns: new FakeVulnScanner() } });
    scanners.start();
    stops.push(() => scanners.stop());
    const canaryEvents = () => deps.logs.lines.filter((line) => String(line['event']).startsWith('clamav.canary.'));
    return { scanners, canaryEvents };
  }

  it('n est prêt qu une fois la sonde et le canari réussis', async () => {
    const { scanners, canaryEvents } = started(fakeClamd());
    await vi.waitFor(() => expect(canaryEvents().map((line) => line['event'])).toEqual(['clamav.canary.passed']), {
      timeout: 10_000,
    });
    expect(scanners.clamavReady()).toBe(true);
  }, 15_000);

  it('reste non prêt quand le canari d un format revient OK, malgré une sonde réussie', async () => {
    const { scanners, canaryEvents } = started(fakeClamd({ blindToCpio: true }));
    await vi.waitFor(() => expect(canaryEvents()).toHaveLength(1), { timeout: 10_000 });
    expect(canaryEvents()[0]).toMatchObject({
      event: 'clamav.canary.failed',
      format: 'rpm',
      code: 'CLAMAV_CANARY_NOT_DETECTED',
    });
    expect(scanners.clamavReady()).toBe(false);
  }, 15_000);

  it('le canari passe par la borne de la taille éprouvée : refusé tant que la sonde échoue', async () => {
    const { scanners, canaryEvents } = started(fakeClamd({ detects: false }));
    await vi.waitFor(() => expect(canaryEvents()).toHaveLength(3), { timeout: 10_000 });
    expect(new Set(canaryEvents().map((line) => line['code']))).toEqual(new Set(['CLAMAV_LIMITS_UNVERIFIED']));
    expect(scanners.clamavReady()).toBe(false);
  }, 15_000);
});
