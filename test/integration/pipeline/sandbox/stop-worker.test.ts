import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Worker } from 'node:worker_threads';
import { afterAll, describe, expect, it } from 'vitest';
import { createZlibGate, terminateOutsideCreation } from '#pipeline/sandbox/zlib-gate.js';

// Arrêt d'un worker pendant la création d'un flux zlib : sans protection, Node 24.22 abandonne tout le processus
// (nodejs/node#67485). Chaque cas tourne dans un processus enfant, dont le code de sortie fait foi.

const dir = mkdtempSync(join(tmpdir(), 'lockmaster-stop-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const script = fileURLToPath(new URL('../../../fixtures/sandbox/stop-worker-process.ts', import.meta.url));

interface Outcome {
  readonly code: unknown;
  readonly elapsedMs: number;
  readonly reused: boolean;
}

async function stopWorker(kind: string, trap: string, cause: string): Promise<Outcome> {
  const { stdout } = await promisify(execFile)(process.execPath, ['--import', 'tsx', script, dir, kind, trap, cause], {
    timeout: 25_000,
  });
  return JSON.parse(stdout) as Outcome;
}

describe('arrêt d un worker pendant la création d un flux', () => {
  it.each([
    ['deb-gzip', 'timeout', 'ANALYSIS_TIMEOUT'],
    ['deb-zstd', 'timeout', 'ANALYSIS_TIMEOUT'],
    ['apk', 'timeout', 'ANALYSIS_TIMEOUT'],
  ])('%s, %s : la tâche échoue, l application survit et le pool resert', async (kind, cause, code) => {
    expect(await stopWorker(kind, 'slow', cause)).toMatchObject({ code, reused: true });
  });

  it('un client qui coupe son envoi à cet instant n arrête pas l application', async () => {
    expect(await stopWorker('deb-gzip', 'slow', 'abort')).toMatchObject({ reused: true });
  });

  it.each(['deb-gzip', 'deb-zstd', 'apk'])('%s : un tas épuisé à cet instant ne tue que le worker', async (kind) => {
    expect(await stopWorker(kind, 'greedy', 'none')).toMatchObject({ code: 'ANALYSIS_CRASHED', reused: true });
  });
});

describe('arrêt d un worker qui ne rend jamais la main', () => {
  it.each([
    ['boucle sans fin', 'loop'],
    ['crée des flux sans fin', 'churn'],
  ])('%s : arrêté dès l échéance (300 ms), et le pool resert', async (_case, trap) => {
    const outcome = await stopWorker('deb-gzip', trap, 'timeout');
    expect(outcome).toMatchObject({ code: 'ANALYSIS_TIMEOUT', reused: true });
    expect(outcome.elapsedMs).toBeLessThan(3000);
  });

  it('annonce une création qui ne finit jamais : arrêté quand même, après une attente bornée', async () => {
    const zlibGate = createZlibGate();
    // Bit 1 : création en cours. Aucun objet natif n'est construit, l'assertion de Node n'est donc pas en jeu.
    const code = `
      const { parentPort, workerData } = require('node:worker_threads');
      Atomics.or(workerData.zlibGate, 0, 1);
      parentPort.postMessage('bloqué');
      for (;;) {}`;
    const worker = new Worker(code, { eval: true, workerData: { zlibGate } });
    await new Promise((resolve) => worker.once('message', resolve));
    const started = performance.now();
    await terminateOutsideCreation(worker, zlibGate);
    expect(worker.threadId).toBe(-1);
    expect(performance.now() - started).toBeGreaterThan(4500);
    expect(performance.now() - started).toBeLessThan(15_000);
  });
});
