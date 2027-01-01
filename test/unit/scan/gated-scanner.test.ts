import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import type { ClamdLimitsGate } from '#scan/clamd-probe.types.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import type { MalwareScanner } from '#scan/types.js';
import { describeMalwareScannerContract } from '#test/contracts/malware-scanner.contract.js';
import { FakeMalwareScanner } from '#test/fakes/malware-scanner.js';
import { eicar } from '#test/helpers/malware-samples.js';

// Antivirus du pipeline borné par la sonde des limites (docs/04 §2.3) : un flux plus long que la taille
// éprouvée par la sonde est refusé (CLAMAV_STREAM_TOO_LARGE, paquet en error), même si clamd l'accepterait :
// au-delà, rien ne prouve qu'il l'analyse en entier ou signale le dépassement.

const MIB = 1024 * 1024;
const EICAR = Buffer.from(eicar());

function gate(verifiedBytes: number): ClamdLimitsGate & { invalidated: number } {
  return {
    invalidated: 0,
    verifiedStreamBytes: () => verifiedBytes,
    invalidate() {
      this.invalidated++;
    },
  };
}

async function* chunks(data: Uint8Array, size = 64 * 1024): AsyncIterable<Uint8Array> {
  for (let offset = 0; offset < data.length; offset += size) yield data.subarray(offset, offset + size);
}

/** clamd qui analyse 2,5 Mio, répond « OK » sur le reste sans alerte, et refuse les flux de plus de 3 Mio. */
function silentAfter(scannedBytes: number, refusedAbove: number): MalwareScanner {
  return {
    async scan(data) {
      const parts: Buffer[] = [];
      for await (const chunk of data) parts.push(Buffer.from(chunk));
      const content = Buffer.concat(parts);
      if (content.length > refusedAbove) throw new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'size limit');
      if (content.subarray(0, scannedBytes).includes(EICAR)) return { status: 'found', signature: 'Eicar' };
      return { status: 'clean' };
    },
    health: async () => {},
    signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
  };
}

describeMalwareScannerContract('GatedMalwareScanner', () => {
  const maxStreamBytes = 4 * MIB;
  return {
    scanner: new GatedMalwareScanner(new FakeMalwareScanner(maxStreamBytes), gate(maxStreamBytes)),
    maxStreamBytes,
  };
});

describe('GatedMalwareScanner', () => {
  it('refuse un flux plus long que la taille éprouvée, même si clamd se tairait dessus', async () => {
    const content = Buffer.concat([Buffer.alloc(Math.floor(2.9 * MIB) - EICAR.length), EICAR]);
    const scanner = new GatedMalwareScanner(silentAfter(2.5 * MIB, 3 * MIB), gate(2 * MIB));
    await expect(scanner.scan(chunks(content))).rejects.toMatchObject({ code: 'CLAMAV_STREAM_TOO_LARGE' });
  });

  it('refuse toute analyse tant que la sonde n a rien prouvé', async () => {
    const scanner = new GatedMalwareScanner(new FakeMalwareScanner(), gate(0));
    await expect(scanner.scan(chunks(Buffer.alloc(10)))).rejects.toMatchObject({ code: 'CLAMAV_LIMITS_UNVERIFIED' });
  });

  it('invalide la preuve quand clamd devient injoignable (redémarré, peut-être reconfiguré)', async () => {
    const limits = gate(4 * MIB);
    const unavailable: MalwareScanner = {
      scan: async () => {
        throw new LockmasterError('CLAMAV_UNAVAILABLE', 'injoignable');
      },
      health: async () => {},
      signatureVersion: async () => ({ engine: 'fake', databaseVersion: 1, databaseDate: new Date() }),
    };
    const scanner = new GatedMalwareScanner(unavailable, limits);
    await expect(scanner.scan(chunks(Buffer.alloc(10)))).rejects.toMatchObject({ code: 'CLAMAV_UNAVAILABLE' });
    expect(limits.invalidated).toBe(1);
  });
});
