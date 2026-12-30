import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { WorkerPool } from '#pipeline/sandbox/pool.js';
import type { AnalysisTarget } from '#pipeline/sandbox/types.js';
import { describePackageAnalyzerContract } from '#test/contracts/package-analyzer.contract.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';

// Pool de worker_threads (docs/01 §4, critère de M4) : un paquet qui boucle ou épuise la mémoire fait
// terminer son worker, la tâche échoue, le fil principal reste disponible et le worker est recréé.

const pools: WorkerPool[] = [];
afterAll(async () => {
  await Promise.all(pools.map((pool) => pool.close()));
});

function pool(options: Partial<ConstructorParameters<typeof WorkerPool>[0]> = {}): WorkerPool {
  const created = new WorkerPool({ size: 2, maxQueued: 16, deadlineMs: 20_000, heapMb: 256, ...options });
  pools.push(created);
  return created;
}

const hostileScript = {
  url: new URL('../../../fixtures/sandbox/hostile-worker.ts', import.meta.url),
  execArgv: ['--import', 'tsx'],
};

describePackageAnalyzerContract('WorkerPool', () => pool());

describe('WorkerPool : isolation', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lockmaster-pool-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const deb = buildDeb();

  function target(name: string): AnalysisTarget {
    const path = join(dir, name);
    writeFileSync(path, deb);
    return { format: 'deb', path, size: deb.length, limits: DEFAULT_LIMITS };
  }

  const codeOf = (error: unknown) => (error as { code?: string }).code;

  it('termine un worker qui boucle à l échéance, sans bloquer le fil principal, puis en recrée un', async () => {
    const analyzer = pool({ size: 1, deadlineMs: 1500, script: hostileScript });
    let ticks = 0;
    const ticker = setInterval(() => {
      ticks += 1;
    }, 50);
    const started = Date.now();
    const error = await analyzer.parse(target('paquet.loop')).catch((caught: unknown) => caught);
    clearInterval(ticker);
    expect(codeOf(error)).toBe('ANALYSIS_TIMEOUT');
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(ticks).toBeGreaterThan(10);
    expect(await analyzer.parse(target('paquet.deb'))).toMatchObject({ name: 'hello' });
  }, 30_000);

  it('termine un worker qui épuise son tas (resourceLimits), puis en recrée un', async () => {
    const analyzer = pool({ size: 1, heapMb: 64, script: hostileScript });
    const error = await analyzer.parse(target('paquet.oom')).catch((caught: unknown) => caught);
    expect(codeOf(error)).toBe('ANALYSIS_CRASHED');
    expect(await analyzer.parse(target('paquet.deb'))).toMatchObject({ name: 'hello' });
  }, 30_000);

  it.each([
    ['un résultat d inspection en réponse à une lecture', 'paquet.wrongfinal', 'parse'],
    ['un format rendu différent de celui demandé', 'paquet.format', 'parse'],
    ['une liste de flux qui ne correspond pas aux flux relayés', 'paquet.streams', 'inspect'],
    ['des morceaux envoyés sans crédit', 'paquet.flood', 'inspect'],
    ['un morceau plus grand que la limite', 'paquet.bigchunk', 'inspect'],
  ] as const)(
    'refuse %s (ANALYSIS_PROTOCOL), puis recrée le worker',
    async (_case, name, task) => {
      const analyzer = pool({ size: 1, script: hostileScript });
      const consume = async (_stream: string, data: AsyncIterable<Uint8Array>) => {
        for await (const _chunk of data) await new Promise((resolve) => setTimeout(resolve, 50));
      };
      const run = task === 'parse' ? analyzer.parse(target(name)) : analyzer.inspect(target(name), consume);
      expect(codeOf(await run.catch((caught: unknown) => caught))).toBe('ANALYSIS_PROTOCOL');
      expect(await analyzer.parse(target('paquet.deb'))).toMatchObject({ name: 'hello' });
    },
    30_000,
  );

  it('fait courir l échéance d une tâche à partir de l obtention du worker, pas de l attente', async () => {
    const analyzer = pool({ size: 1, deadlineMs: 2000, script: hostileScript });
    const looping = analyzer.parse(target('occupe.loop')).catch((caught: unknown) => caught);
    const parsed = await analyzer.parse(target('patient.deb'), { deadlineMs: 1000 });
    expect(parsed).toMatchObject({ name: 'hello' });
    expect(codeOf(await looping)).toBe('ANALYSIS_TIMEOUT');
  }, 30_000);

  it('applique l échéance propre à une tâche si elle est plus courte que celle du pool', async () => {
    const analyzer = pool({ size: 1, deadlineMs: 20_000, script: hostileScript });
    const started = Date.now();
    const error = await analyzer.parse(target('court.loop'), { deadlineMs: 800 }).catch((caught: unknown) => caught);
    expect(codeOf(error)).toBe('ANALYSIS_TIMEOUT');
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 30_000);

  it('refuse une tâche quand la file d attente est pleine (ANALYSIS_BUSY)', async () => {
    const analyzer = pool({ size: 1, maxQueued: 1, deadlineMs: 1500, script: hostileScript });
    const looping = analyzer.parse(target('plein.loop')).catch((caught: unknown) => caught);
    const queued = analyzer.parse(target('plein.deb'));
    expect(codeOf(await analyzer.parse(target('refuse.deb')).catch((caught: unknown) => caught))).toBe('ANALYSIS_BUSY');
    expect(codeOf(await looping)).toBe('ANALYSIS_TIMEOUT');
    expect(await queued).toMatchObject({ name: 'hello' });
  }, 30_000);

  it('refuse une réponse hors protocole (fail closed)', async () => {
    const analyzer = pool({ size: 1, script: hostileScript });
    expect(codeOf(await analyzer.parse(target('paquet.garbage')).catch((caught: unknown) => caught))).toBe(
      'ANALYSIS_PROTOCOL',
    );
    expect(await analyzer.parse(target('paquet.deb'))).toMatchObject({ name: 'hello' });
  }, 30_000);

  it('ne transmet aucune variable d environnement au worker', async () => {
    process.env['LOCKMASTER_TEST_SANDBOX'] = 'valeur';
    try {
      const analyzer = pool({ size: 1, script: hostileScript });
      const error = await analyzer.parse(target('paquet.env')).catch((caught: unknown) => caught);
      expect((error as Error).message).toBe('env:0');
    } finally {
      delete process.env['LOCKMASTER_TEST_SANDBOX'];
    }
  }, 30_000);

  it('fait attendre les tâches au-delà de la taille du pool, et les annule sur demande', async () => {
    const analyzer = pool({ size: 1, deadlineMs: 2000, script: hostileScript });
    const looping = analyzer.parse(target('attente.loop')).catch((caught: unknown) => caught);
    const controller = new AbortController();
    const waiting = analyzer
      .parse(target('attente.deb'), { signal: controller.signal })
      .catch((caught: unknown) => caught);
    controller.abort(new Error('annulé'));
    expect(((await waiting) as Error).message).toBe('annulé');
    expect(codeOf(await looping)).toBe('ANALYSIS_TIMEOUT');
  }, 30_000);

  it('refuse toute tâche une fois fermé', async () => {
    const analyzer = pool({ size: 1 });
    await analyzer.close();
    expect(codeOf(await analyzer.parse(target('ferme.deb')).catch((caught: unknown) => caught))).toBe(
      'ANALYSIS_POOL_CLOSED',
    );
  });
});
