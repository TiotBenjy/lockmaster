import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { ClamavHealth } from '#scan/clamav-health.js';
import { limitsProbeStream, MIN_PROBE_BYTES, probeClamdLimits } from '#scan/clamd-probe.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { testDeps } from '#test/helpers/deps.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Sonde des limites de clamd (docs/04 §2.3) : seul un clamd qui analyse tout flux admis, ou qui signale le
// dépassement (AlertExceedsMax), est déclaré sûr. Les faux clamd ci-dessous imitent chaque configuration.

const MIB = 1024 * 1024;
const EICAR = Buffer.from(eicar());

async function collect(data: AsyncIterable<Uint8Array>, limit = Number.POSITIVE_INFINITY): Promise<Buffer> {
  const parts: Buffer[] = [];
  let total = 0;
  for await (const chunk of data) {
    if (total >= limit) continue;
    const kept = Buffer.from(chunk).subarray(0, limit - total);
    parts.push(kept);
    total += kept.length;
  }
  return Buffer.concat(parts);
}

/** clamd qui analyse les `scannedBytes` premiers octets puis répond « OK » sans alerte (défaut de clamd). */
function silentLimit(scannedBytes: number): MalwareScanner {
  return scanner(async (data) => {
    const content = await collect(data, scannedBytes);
    return content.includes(EICAR) ? { status: 'found', signature: 'Eicar' } : { status: 'clean' };
  });
}

function scanner(scan: (data: AsyncIterable<Uint8Array>) => Promise<MalwareVerdict>): MalwareScanner {
  return {
    scan,
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
}

function failing(code: string, whenLongerThan = 0): MalwareScanner {
  return scanner(async (data) => {
    const content = await collect(data);
    if (content.length > whenLongerThan) throw new LockmasterError(code, 'refus');
    return content.includes(EICAR) ? { status: 'found', signature: 'Eicar' } : { status: 'clean' };
  });
}

describe('flux de sonde', () => {
  it('fait au plus la taille demandée, en blocs tar, et porte le fichier de test en dernier', async () => {
    const content = await collect(limitsProbeStream(2 * MIB));
    expect(content.length).toBeLessThanOrEqual(2 * MIB);
    expect(content.length % 512).toBe(0);
    expect(content.indexOf(EICAR)).toBeGreaterThan(2 * MIB - 4096);
  });

  it('ne contient pas la chaîne EICAR en clair dans le code de l application', async () => {
    const { readFileSync } = await import('node:fs');
    const source = readFileSync(new URL('../../../src/modules/scan/clamd-probe.ts', import.meta.url));
    expect(source.includes(EICAR)).toBe(false);
  });
});

describe('probeClamdLimits', () => {
  it('déclare sûr un clamd qui analyse le flux entier', async () => {
    expect(await probeClamdLimits(silentLimit(Number.POSITIVE_INFINITY), 2 * MIB)).toMatchObject({
      status: 'verified',
    });
  });

  it('déclare dangereux un clamd qui s arrête avant la fin sans alerte (MaxScanSize, MaxFileSize)', async () => {
    expect(await probeClamdLimits(silentLimit(MIB), 2 * MIB)).toMatchObject({ status: 'unsafe' });
  });

  it('déclare sûr un clamd qui signale le dépassement (Heuristics.Limits.Exceeded)', async () => {
    expect(await probeClamdLimits(failing('CLAMAV_LIMITS_EXCEEDED'), 2 * MIB)).toMatchObject({ status: 'verified' });
  });

  it('recommence à la moitié quand clamd refuse la longueur du flux (StreamMaxLength)', async () => {
    const result = await probeClamdLimits(failing('CLAMAV_STREAM_TOO_LARGE', 3 * MIB), 8 * MIB);
    expect(result).toEqual({ status: 'verified', probedBytes: 2 * MIB });
  });

  it('déclare dangereux un clamd qui refuse même la plus petite sonde', async () => {
    const result = await probeClamdLimits(failing('CLAMAV_STREAM_TOO_LARGE', MIN_PROBE_BYTES / 2), 4 * MIB);
    expect(result.status).toBe('unsafe');
  });

  it('laisse non vérifié un clamd injoignable', async () => {
    expect(await probeClamdLimits(failing('CLAMAV_UNAVAILABLE'), 2 * MIB)).toMatchObject({
      status: 'unverified',
      code: 'CLAMAV_UNAVAILABLE',
    });
  });
});

describe('ClamavHealth', () => {
  const options = { maxStreamBytes: 2 * MIB, maxSignatureAgeMs: 48 * 3600 * 1000, checkIntervalMs: 60_000 };
  const { logger } = testDeps();

  it('n est prêt qu après une sonde réussie', async () => {
    const health = new ClamavHealth(silentLimit(Number.POSITIVE_INFINITY), options, { now: () => new Date() }, logger);
    expect(health.limitsVerified()).toBe(false);
    await health.check();
    expect(health.limitsVerified()).toBe(true);
    expect(health.state()).toEqual({ limits: 'verified', signaturesStale: false });
    await health.stop();
  });

  it('reste non prêt avec un clamd aux limites dangereuses', async () => {
    const health = new ClamavHealth(silentLimit(MIB), options, { now: () => new Date() }, logger);
    await health.check();
    expect(health.limitsVerified()).toBe(false);
    await health.stop();
  });

  it('signale des signatures plus vieilles que max_signature_age', async () => {
    const old = scanner(async () => ({ status: 'found', signature: 'Eicar' }));
    old.signatureVersion = async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date(0) });
    const health = new ClamavHealth(old, options, { now: () => new Date() }, logger);
    await health.check();
    expect(health.state()).toEqual({ limits: 'verified', signaturesStale: true });
    await health.stop();
  });
});
