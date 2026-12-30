import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { PackageFormatName } from '#domain/package.js';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import type { AnalysisTarget, PackageAnalyzer } from '#pipeline/sandbox/types.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { buildRpm } from '#test/fixtures/builders/rpm.js';

// Suite de conformité de `PackageAnalyzer` : le pool de workers et le faux en processus la passent.

const MARKER = 'MARQUEUR-ANALYSE';

async function collect(chunks: AsyncIterable<Uint8Array>): Promise<string> {
  const parts: Uint8Array[] = [];
  for await (const chunk of chunks) parts.push(chunk);
  return Buffer.concat(parts).toString('latin1');
}

function codeOf(error: unknown): string {
  return (error as { code?: string }).code ?? 'sans code';
}

export function describePackageAnalyzerContract(name: string, create: () => PackageAnalyzer): void {
  describe(`contrat PackageAnalyzer (${name})`, () => {
    const dir = mkdtempSync(join(tmpdir(), 'lockmaster-analyzer-'));
    const analyzer = create();
    let count = 0;
    afterAll(() => rmSync(dir, { recursive: true, force: true }));

    function target(format: PackageFormatName, bytes: Uint8Array): AnalysisTarget {
      count += 1;
      const path = join(dir, `blob-${count}`);
      writeFileSync(path, bytes);
      return { format, path, size: bytes.length, limits: DEFAULT_LIMITS };
    }

    it.each([
      ['deb', buildDeb(), { name: 'hello', version: '2.10-3', arch: 'amd64' }],
      ['rpm', buildRpm(), { name: 'hello', version: '2.10-3.el9', arch: 'x86_64' }],
      ['apk', buildApk(), { name: 'hello', version: '2.10-r3', arch: 'x86_64' }],
    ] as const)('lit un paquet %s valide', async (format, bytes, identity) => {
      expect(await analyzer.parse(target(format, bytes))).toMatchObject({ format, ...identity, size: bytes.length });
    });

    it('rend une FormatError à code stable pour un paquet invalide', async () => {
      const error = await analyzer
        .parse(target('deb', Buffer.from('pas un paquet')))
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(FormatError);
      expect(codeOf(error)).toMatch(/^FORMAT_/);
    });

    it('rend BLOB_NOT_FOUND pour un blob absent', async () => {
      const missing = { format: 'deb', path: join(dir, 'absent'), size: 10, limits: DEFAULT_LIMITS } as const;
      expect(codeOf(await analyzer.parse(missing).catch((error: unknown) => error))).toBe('BLOB_NOT_FOUND');
    });

    it('diffuse chaque flux interne en entier, dans l ordre, puis rend l inventaire', async () => {
      const deb = buildDeb({
        controlFiles: { postinst: `#!/bin/sh\necho ${MARKER}\n` },
        dataFiles: [{ path: './usr/bin/sudo', data: 'binaire', mode: 0o4755 }],
      });
      const seen: Array<[string, string]> = [];
      const result = await analyzer.inspect(target('deb', deb), async (stream, data) => {
        seen.push([stream, await collect(data)]);
      });
      expect(seen.map(([stream]) => stream)).toEqual(['control.tar', 'data.tar']);
      expect(seen[0]?.[1]).toContain(MARKER);
      expect(result.streams).toEqual(['control.tar', 'data.tar']);
      expect(result.inventory.setuid).toEqual(['/usr/bin/sudo']);
    });

    it('échoue si le lecteur échoue, avec son erreur', async () => {
      const refused = new Error('antivirus injoignable');
      const error = await analyzer
        .inspect(target('deb', buildDeb()), async () => Promise.reject(refused))
        .catch((caught: unknown) => caught);
      expect(error).toBe(refused);
    });

    it('échoue si le lecteur abandonne un flux avant sa fin', async () => {
      const error = await analyzer
        .inspect(target('deb', buildDeb()), async () => undefined)
        .catch((caught: unknown) => caught);
      expect(codeOf(error)).toBe('ANALYSIS_STREAM_ABANDONED');
    });

    it('échoue sans attendre l échéance si le lecteur rend la main au milieu d un long flux', async () => {
      // 3 Mio incompressibles : bien plus de morceaux que la fenêtre d'avance du worker.
      const large = buildDeb({
        dataCompression: 'gzip',
        dataFiles: [{ path: './usr/lib/blob', data: randomBytes(3 * 1024 * 1024) }],
      });
      const started = Date.now();
      const error = await analyzer
        .inspect(target('deb', large), async (stream, data) => {
          if (stream !== 'data.tar') {
            await collect(data);
            return;
          }
          for await (const _chunk of data) break;
        })
        .catch((caught: unknown) => caught);
      expect(codeOf(error)).toBe('ANALYSIS_STREAM_ABANDONED');
      expect(Date.now() - started).toBeLessThan(5000);
    });

    it('rend une FormatError pour une bombe de décompression, après l avoir signalée au lecteur', async () => {
      // 8 Mio de zéros : ratio de décompression très au-delà de 100 (limits.ts).
      const bomb = buildDeb({
        dataCompression: 'gzip',
        dataFiles: [{ path: './zeros', data: Buffer.alloc(8 * 1024 * 1024) }],
      });
      const readerErrors: unknown[] = [];
      const error = await analyzer
        .inspect(target('deb', bomb), async (_stream, data) => {
          await collect(data).catch((caught: unknown) => {
            readerErrors.push(caught);
            throw caught;
          });
        })
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(FormatError);
      expect(codeOf(error)).toBe('FORMAT_LIMIT_EXCEEDED');
      expect(readerErrors).toHaveLength(1);
    });

    it('reste utilisable après un paquet refusé', async () => {
      await analyzer.parse(target('deb', Buffer.from('invalide'))).catch(() => undefined);
      expect(await analyzer.parse(target('deb', buildDeb()))).toMatchObject({ name: 'hello' });
    });
  });
}
