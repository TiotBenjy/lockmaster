import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createClamdScanner } from '#scan/clamd.js';
import { probeClamdLimits } from '#scan/clamd-probe.js';
import { startClamd } from '../support/clamd-server.js';
import type { ClamdLimits, ClamdServer } from '../support/clamd-server.types.js';

// Sonde des limites (docs/04 §2.3) face au clamd de l'image épinglée : un clamd qui signale le dépassement
// ou qui analyse tout est déclaré sûr, celui qui répond « OK » au-delà de ses limites est refusé. Le cas
// « analyse tout » prouve aussi que clamd ouvre le tar imbriqué et y trouve le fichier de test.

const MIB = 1024 * 1024;

function describeClamd(title: string, limits: ClamdLimits, expected: 'verified' | 'unsafe'): void {
  describe(title, () => {
    let clamd: ClamdServer;
    beforeAll(async () => {
      clamd = await startClamd(limits);
    }, 180_000);
    afterAll(async () => {
      await clamd?.stop();
    });

    it(`rend « ${expected} » pour une sonde de 2 Mio`, async () => {
      const scanner = createClamdScanner({ address: clamd.unixAddress, timeoutMs: 30_000, maxStreamBytes: 2 * MIB });
      const result = await probeClamdLimits(scanner, 2 * MIB);
      expect(result, await clamd.logs()).toMatchObject({ status: expected });
    }, 60_000);
  });
}

describeClamd(
  'clamd aux limites basses avec AlertExceedsMax',
  { streamMaxLength: '4M', maxScanSize: '1M', maxFileSize: '1M', alertExceedsMax: true },
  'verified',
);

describeClamd(
  'clamd aux limites basses sans AlertExceedsMax',
  { streamMaxLength: '4M', maxScanSize: '1M', maxFileSize: '1M', alertExceedsMax: false },
  'unsafe',
);

describeClamd(
  'clamd aux limites au moins égales à max_stream_bytes, sans alerte nécessaire',
  { streamMaxLength: '8M', maxScanSize: '8M', maxFileSize: '8M', alertExceedsMax: false },
  'verified',
);
