import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { inspectRpm, replaceRpmSignature } from '#formats/rpm/resign.js';
import { WorkerPool } from '#pipeline/sandbox/pool.js';
import type { AnalysisTarget, WorkerScript } from '#pipeline/sandbox/types.js';
import { buildRpm, type RpmSpec } from '#test/fixtures/builders/rpm.js';

// Inspection d'un RPM dans un worker avant sa signature (docs/03 §3.4, SEC-25) : le rapport d'un worker compromis ne
// fait jamais signer un autre en-tête que celui du blob.

const dir = mkdtempSync(join(tmpdir(), 'lockmaster-inspect-rpm-'));
const pools: WorkerPool[] = [];
afterAll(async () => {
  await Promise.all(pools.map((pool) => pool.close()));
  rmSync(dir, { recursive: true, force: true });
});

const hostileScript: WorkerScript = {
  url: new URL('../../../fixtures/sandbox/hostile-rpm-worker.ts', import.meta.url),
  execArgv: ['--import', 'tsx'],
};

function pool(options: { script?: WorkerScript; deadlineMs?: number } = {}): WorkerPool {
  const created = new WorkerPool({ size: 1, maxQueued: 4, deadlineMs: 20_000, heapMb: 256, ...options });
  pools.push(created);
  return created;
}

function target(name: string, spec: RpmSpec = {}): AnalysisTarget {
  const bytes = buildRpm(spec);
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return { format: 'rpm', path, size: bytes.length, limits: DEFAULT_LIMITS };
}

async function codeOf(attempt: Promise<unknown>): Promise<string | undefined> {
  try {
    await attempt;
    return undefined;
  } catch (error) {
    return (error as { code?: string }).code;
  }
}

describe('WorkerPool.inspectRpm', () => {
  it('rend la même inspection que le parseur, utilisable pour signer', async () => {
    const inspected = await pool().inspectRpm(target('bon.rpm'));
    const direct = await inspectRpm(new BufferSource(buildRpm()), { limits: DEFAULT_LIMITS });
    expect(inspected.parsed).toEqual(direct.parsed);
    expect(Buffer.from(inspected.header).equals(direct.header)).toBe(true);
    // Paquet de signature v4, binaire, RSA, SHA-512 : en-tête à longueur sur deux octets puis corps factice.
    const signature = Buffer.concat([Buffer.from([0x89, 1, 0, 4, 0, 1, 10]), Buffer.alloc(252)]);
    expect(replaceRpmSignature(inspected, signature)).toEqual(replaceRpmSignature(direct, signature));
  });

  it.each([
    ['octets après le payload', { trailing: Buffer.from('suite') }],
    ['sans PAYLOADDIGEST', { omit: [5092, 5093] }],
  ])('refuse un paquet non signable (%s)', async (_case, spec) => {
    expect(await codeOf(pool().inspectRpm(target('refuse.rpm', spec)))).toMatch(/^FORMAT_/);
  });

  it('refuse un autre format que rpm', async () => {
    expect(await codeOf(pool().inspectRpm({ ...target('faux.deb'), format: 'deb' }))).toBe('ANALYSIS_FAILED');
  });

  it.each([
    ['un résultat de lecture simple', 'parsed', 'ANALYSIS_PROTOCOL'],
    ['une autre taille que celle demandée', 'size', 'ANALYSIS_PROTOCOL'],
    ['un autre format', 'format', 'ANALYSIS_PROTOCOL'],
    ['une empreinte mal formée', 'md5', 'ANALYSIS_PROTOCOL'],
    ['un champ de trop', 'extra', 'ANALYSIS_PROTOCOL'],
    ['un en-tête différent de celui du fichier', 'header', 'FORMAT_INVALID'],
  ])(
    'refuse d un worker compromis %s',
    async (_case, extension, code) => {
      const analyzer = pool({ script: hostileScript });
      expect(await codeOf(analyzer.inspectRpm(target(`piege.${extension}`)))).toBe(code);
      expect((await analyzer.inspectRpm(target('suivant.rpm'))).parsed.name).toBe('hello');
    },
    30_000,
  );

  it('refuse un rapport d inspection, même exact, en réponse à une simple lecture', async () => {
    const analyzer = pool({ script: hostileScript });
    expect(await codeOf(analyzer.parse(target('lecture.exact')))).toBe('ANALYSIS_PROTOCOL');
  }, 30_000);

  it('termine un worker qui boucle à l échéance', async () => {
    const analyzer = pool({ script: hostileScript, deadlineMs: 2000 });
    expect(await codeOf(analyzer.inspectRpm(target('piege.loop')))).toBe('ANALYSIS_TIMEOUT');
    expect((await analyzer.inspectRpm(target('apres.rpm'))).parsed.name).toBe('hello');
  }, 30_000);
});
