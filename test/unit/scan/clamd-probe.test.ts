import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { ClamavHealth } from '#scan/clamav-health.js';
import { MIN_PROBE_BYTES, probeClamdLimits } from '#scan/clamd-probe.js';
import { depthProbeStream, filesProbeStream, sizeProbeStream } from '#scan/clamd-probe-streams.js';
import type { MalwareScanner, MalwareVerdict } from '#scan/types.js';
import { testDeps } from '#test/helpers/deps.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Sonde des limites de clamd (docs/04 §2.3) : seul un clamd qui analyse tout flux admis, ou qui signale le
// dépassement (AlertExceedsMax), est déclaré sûr. Les faux clamd ci-dessous imitent chaque configuration.

const MIB = 1024 * 1024;
const EICAR = Buffer.from(eicar());
const probe = (maxStreamBytes: number, maxFiles = 100) => ({ maxStreamBytes, maxFiles });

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

/** Membres d'une archive tar en mémoire (nom, contenu). */
function tarEntries(content: Buffer): Array<{ name: string; data: Buffer }> {
  const entries: Array<{ name: string; data: Buffer }> = [];
  let offset = 0;
  while (offset + 512 <= content.length) {
    const header = content.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const name = header.subarray(0, 100).toString('latin1').replace(/\0.*$/s, '');
    const size = Number.parseInt(header.subarray(124, 136).toString('latin1').replace(/\0.*$/s, ''), 8);
    entries.push({ name, data: content.subarray(offset + 512, offset + 512 + size) });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return entries;
}

const isTar = (data: Buffer) => data.length >= 512 && data.subarray(257, 262).toString('latin1') === 'ustar';

function tarFiles(content: Buffer): Buffer[] {
  return tarEntries(content).map((entry) => entry.data);
}

/** Niveau d'imbrication du fichier de test (1 : membre de l'archive reçue). */
function tarDepthOfEicar(content: Buffer, depth = 1): number {
  for (const { data } of tarEntries(content)) {
    if (data.equals(EICAR)) return depth;
    if (isTar(data)) {
      const found = tarDepthOfEicar(data, depth + 1);
      if (found > 0) return found;
    }
  }
  return 0;
}

interface ClamdModel {
  /** MaxRecursion : niveaux d'archives ouverts. */
  maxRecursion: number;
  /** MaxFiles : fichiers analysés par flux. */
  maxFiles: number;
  /** MaxScanSize : octets analysés ; au-delà, le reste est ignoré. */
  scanBytes?: number;
  /** StreamMaxLength : flux plus long refusé. */
  streamMax?: number;
  /** AlertExceedsMax : dépassement signalé (Heuristics.Limits.Exceeded) au lieu de « OK ». */
  alert: boolean;
}

/** Faux clamd qui ouvre les tar comme le vrai, dans ses limites, et reconnaît le fichier de test entier. */
function modelClamd(model: ClamdModel): MalwareScanner {
  return scanner(async (data) => {
    let content = await collect(data);
    if (content.length > (model.streamMax ?? Number.POSITIVE_INFINITY)) {
      throw new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'INSTREAM size limit exceeded');
    }
    let exceeded = false;
    if (content.length > (model.scanBytes ?? Number.POSITIVE_INFINITY)) {
      exceeded = true;
      content = content.subarray(0, model.scanBytes);
    }
    let files = 0;
    const walk = (buffer: Buffer, depth: number): boolean => {
      if (buffer.equals(EICAR)) return true;
      if (!isTar(buffer)) return false;
      if (depth > model.maxRecursion) {
        exceeded = true;
        return false;
      }
      for (const { data: member } of tarEntries(buffer)) {
        files++;
        if (files > model.maxFiles) {
          exceeded = true;
          return false;
        }
        if (walk(member, depth + 1)) return true;
      }
      return false;
    };
    if (walk(content, 1)) return { status: 'found', signature: 'Eicar' };
    if (exceeded && model.alert) throw new LockmasterError('CLAMAV_LIMITS_EXCEEDED', 'Heuristics.Limits.Exceeded');
    return { status: 'clean' };
  });
}

describe('flux de sonde', () => {
  it('fait au plus la taille demandée, en blocs tar, et porte le fichier de test en dernier', async () => {
    const content = await collect(sizeProbeStream(2 * MIB));
    expect(content.length).toBeLessThanOrEqual(2 * MIB);
    expect(content.length % 512).toBe(0);
    expect(content.indexOf(EICAR)).toBeGreaterThan(2 * MIB - 4096);
  });

  it('ne contient pas la chaîne EICAR en clair dans le code de l application', async () => {
    const { readFileSync } = await import('node:fs');
    for (const file of ['clamd-probe.ts', 'clamd-probe-streams.ts']) {
      const source = readFileSync(new URL(`../../../src/modules/scan/${file}`, import.meta.url));
      expect(source.includes(EICAR)).toBe(false);
    }
  });

  it('sonde de profondeur : tar imbriqués au-delà de toute récursion admise, fichier de test au fond', async () => {
    const content = await collect(depthProbeStream(64));
    expect(tarDepthOfEicar(content)).toBe(64);
  });

  it('sonde du nombre de fichiers : le fichier de test vient après les autres', async () => {
    const content = await collect(filesProbeStream(1000));
    expect(tarFiles(content)).toHaveLength(1000);
    expect(tarFiles(content).at(-1)?.equals(EICAR)).toBe(true);
  });
});

describe('probeClamdLimits', () => {
  it('déclare sûr un clamd qui analyse le flux entier', async () => {
    expect(await probeClamdLimits(silentLimit(Number.POSITIVE_INFINITY), probe(2 * MIB))).toMatchObject({
      status: 'verified',
    });
  });

  it('déclare dangereux un clamd qui s arrête avant la fin sans alerte (MaxScanSize, MaxFileSize)', async () => {
    expect(await probeClamdLimits(silentLimit(MIB), probe(2 * MIB))).toMatchObject({ status: 'unsafe' });
  });

  it('déclare sûr un clamd qui signale le dépassement (Heuristics.Limits.Exceeded)', async () => {
    expect(await probeClamdLimits(failing('CLAMAV_LIMITS_EXCEEDED'), probe(2 * MIB))).toMatchObject({
      status: 'verified',
    });
  });

  it('sous un StreamMaxLength plus bas, ne prouve les limites que jusqu à la taille éprouvée', async () => {
    const clamd = modelClamd({
      maxRecursion: 2000,
      maxFiles: 100_000,
      scanBytes: 2.5 * MIB,
      streamMax: 3 * MIB,
      alert: false,
    });
    const result = await probeClamdLimits(clamd, probe(8 * MIB));
    // 4 Mio refusés, 2 Mio analysés en entier : rien n'est prouvé entre 2 et 3 Mio, où clamd se tairait.
    expect(result).toMatchObject({ status: 'verified', probedBytes: 2 * MIB });
  });

  it('déclare dangereux un clamd qui refuse même la plus petite sonde', async () => {
    const result = await probeClamdLimits(failing('CLAMAV_STREAM_TOO_LARGE', MIN_PROBE_BYTES / 2), probe(4 * MIB));
    expect(result.status).toBe('unsafe');
  });

  it('laisse non vérifié un clamd injoignable', async () => {
    expect(await probeClamdLimits(failing('CLAMAV_UNAVAILABLE'), probe(2 * MIB))).toMatchObject({
      status: 'unverified',
      code: 'CLAMAV_UNAVAILABLE',
    });
  });
});

describe('probeClamdLimits : récursion et nombre de fichiers', () => {
  it('déclare dangereux un clamd qui s arrête à MaxRecursion sans alerte', async () => {
    const clamd = modelClamd({ maxRecursion: 17, maxFiles: 100_000, alert: false });
    expect(await probeClamdLimits(clamd, probe(2 * MIB))).toMatchObject({ status: 'unsafe', probe: 'depth' });
  });

  it('déclare dangereux un clamd qui s arrête à MaxFiles sans alerte', async () => {
    // Chaque niveau de la sonde de récursion compte aussi pour un fichier : MaxFiles au-dessus de PROBE_DEPTH.
    const clamd = modelClamd({ maxRecursion: 2000, maxFiles: 1500, alert: false });
    expect(await probeClamdLimits(clamd, probe(2 * MIB, 2000))).toMatchObject({ status: 'unsafe', probe: 'files' });
  });

  it('déclare sûr un clamd aux limites courantes qui signale chaque dépassement', async () => {
    const clamd = modelClamd({ maxRecursion: 17, maxFiles: 500, scanBytes: MIB, alert: true });
    expect(await probeClamdLimits(clamd, probe(2 * MIB, 1000))).toMatchObject({ status: 'verified' });
  });

  it('déclare sûr sans alerte un clamd qui analyse plus de fichiers qu un paquet admis n en contient', async () => {
    const clamd = modelClamd({ maxRecursion: 2000, maxFiles: 2000, alert: false });
    expect(await probeClamdLimits(clamd, probe(2 * MIB, 1000))).toMatchObject({ status: 'verified' });
  });
});

describe('ClamavHealth', () => {
  const options = {
    maxStreamBytes: 2 * MIB,
    maxFiles: 100,
    maxSignatureAgeMs: 48 * 3600 * 1000,
    checkIntervalMs: 60_000,
  };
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

  it('expose la taille éprouvée, et zéro tant que la sonde n a pas réussi', async () => {
    const health = new ClamavHealth(silentLimit(Number.POSITIVE_INFINITY), options, { now: () => new Date() }, logger);
    expect(health.verifiedStreamBytes()).toBe(0);
    await health.check();
    expect(health.verifiedStreamBytes()).toBe(2 * MIB);
    await health.stop();
  });

  it('re-sonde quand la version de clamd change, et invalide la preuve sur clamd injoignable', async () => {
    let probes = 0;
    let version = 1;
    let reachable = true;
    const clamd = scanner(async (data) => {
      probes++;
      const content = await collect(data);
      if (!reachable) throw new LockmasterError('CLAMAV_UNAVAILABLE', 'injoignable');
      return content.includes(EICAR) ? { status: 'found', signature: 'Eicar' } : { status: 'clean' };
    });
    clamd.signatureVersion = async () => {
      if (!reachable) throw new LockmasterError('CLAMAV_UNAVAILABLE', 'injoignable');
      return { engine: 'fake', databaseVersion: version, databaseDate: new Date() };
    };
    const health = new ClamavHealth(clamd, options, { now: () => new Date() }, logger);
    await health.check();
    const afterFirst = probes;
    await health.check();
    expect(probes).toBe(afterFirst);
    version = 2;
    await health.check();
    expect(probes).toBeGreaterThan(afterFirst);
    expect(health.limitsVerified()).toBe(true);
    health.invalidate();
    expect(health.limitsVerified()).toBe(false);
    reachable = false;
    await health.check();
    expect(health.limitsVerified()).toBe(false);
    reachable = true;
    await health.check();
    expect(health.limitsVerified()).toBe(true);
    await health.stop();
  });

  it('change de génération à chaque nouvelle preuve et à chaque perte de la preuve (canari, SEC-14)', async () => {
    const health = new ClamavHealth(silentLimit(Number.POSITIVE_INFINITY), options, { now: () => new Date() }, logger);
    const initial = health.generation();
    await health.check();
    const verified = health.generation();
    expect(verified).not.toBe(initial);
    await health.check();
    expect(health.generation()).toBe(verified);
    health.invalidate();
    expect(health.generation()).not.toBe(verified);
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
