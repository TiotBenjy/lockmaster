import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { createClamdScanner } from '#scan/clamd.js';
import type { MalwareVerdict } from '#scan/types.js';
import { describeMalwareScannerContract } from '#test/contracts/malware-scanner.contract.js';
import { InProcessAnalyzer } from '#test/fakes/package-analyzer.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { TEST_MARKER, TEST_SIGNATURES } from '#test/helpers/malware-samples.js';
import { startClamd } from '../support/clamd-server.js';
import type { ClamdServer } from '../support/clamd-server.types.js';

// Client clamd face au vrai clamd de l'image épinglée (ADR-0005, ADR-0016), base de test seulement :
// suite de conformité en socket Unix et en TCP, limites de clamd traitées en erreur (AlertExceedsMax),
// et SEC-01 : un motif dans un .deb n'est vu qu'une fois le flux interne décompressé.

const CLIENT_LIMIT = 2 * 1024 * 1024;
let clamd: ClamdServer;
const work = mkdtempSync(join(tmpdir(), 'lockmaster-clamd-deb-'));

beforeAll(async () => {
  clamd = await startClamd();
}, 180_000);
afterAll(async () => {
  await clamd?.stop();
  rmSync(work, { recursive: true, force: true });
});

const scannerAt = (address: string, maxStreamBytes = CLIENT_LIMIT) =>
  createClamdScanner({ address, timeoutMs: 30_000, maxStreamBytes });

describeMalwareScannerContract('clamd, socket Unix', () => ({
  scanner: scannerAt(clamd.unixAddress),
  maxStreamBytes: CLIENT_LIMIT,
}));

describeMalwareScannerContract('clamd, TCP', () => ({
  scanner: scannerAt(clamd.tcpAddress),
  maxStreamBytes: CLIENT_LIMIT,
}));

async function* chunks(data: Uint8Array, size: number): AsyncIterable<Uint8Array> {
  for (let offset = 0; offset < data.length; offset += size) yield data.subarray(offset, offset + size);
}

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? (error as Error).message;
  }
}

describe('clamd réel : limites de taille (docs/04 §2.3)', () => {
  it('traite un flux au-delà de MaxFileSize comme une erreur, pas comme propre (AlertExceedsMax)', async () => {
    const scanner = scannerAt(clamd.unixAddress, 64 * 1024 * 1024);
    const data = randomBytes(1536 * 1024);
    expect(await codeOf(() => scanner.scan(chunks(data, 65_536)))).toBe('CLAMAV_LIMITS_EXCEEDED');
  });

  it('traite un flux au-delà de StreamMaxLength comme une erreur', async () => {
    const scanner = scannerAt(clamd.unixAddress, 64 * 1024 * 1024);
    const data = randomBytes(5 * 1024 * 1024);
    expect(await codeOf(() => scanner.scan(chunks(data, 65_536)))).toBe('CLAMAV_STREAM_TOO_LARGE');
  });
});

describe('clamd réel : version de la base', () => {
  it('refuse une réponse sans version de base (base de test seule) : fraîcheur invérifiable', async () => {
    expect(await codeOf(() => scannerAt(clamd.unixAddress).signatureVersion())).toBe('CLAMAV_BAD_RESPONSE');
  });
});

describe('clamd réel : SEC-01, flux internes décompressés', () => {
  // En brut, clamd ne voit pas le motif d'un data.tar en gzip ou zstd ; en xz, ClamAV 1.4.6 le trouve
  // (docs/11 §3). Dans tous les cas, le data.tar décompressé par Lockmaster est analysé.
  it.each([
    ['gzip', true],
    ['zstd', true],
    ['xz', false],
  ] as const)(
    'voit le motif dans le data.tar.%s décompressé (non vu dans le .deb brut : %s)',
    async (compression, invisibleInRawPackage) => {
      const scanner = scannerAt(clamd.unixAddress);
      const deb = buildDeb({
        dataCompression: compression,
        dataFiles: [{ path: './usr/bin/piege', data: `#!/bin/sh\necho ${TEST_MARKER}\n`, mode: 0o755 }],
      });
      if (invisibleInRawPackage) expect(await scanner.scan(chunks(deb, 65_536))).toEqual({ status: 'clean' });
      const path = join(work, `paquet-${compression}.deb`);
      writeFileSync(path, deb);
      const verdicts: Record<string, MalwareVerdict> = {};
      await new InProcessAnalyzer().inspect(
        { format: 'deb', path, size: deb.length, limits: DEFAULT_LIMITS },
        async (stream, data) => {
          verdicts[stream] = await scanner.scan(data);
        },
      );
      expect(verdicts).toEqual({
        'control.tar': { status: 'clean' },
        'data.tar': { status: 'found', signature: TEST_SIGNATURES.marker },
      });
    },
  );
});
