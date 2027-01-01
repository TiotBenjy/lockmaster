import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { WorkerPool } from '#pipeline/sandbox/pool.js';
import type { AnalysisOptions, AnalysisTarget } from '#pipeline/sandbox/types.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';

// Processus à part : un arrêt mal protégé y déclenche une assertion native, qui tuerait le processus de test.
// Arguments : dossier de travail, sorte de paquet, extension du piège, cause de l'arrêt (`timeout`, `abort`, `none`).
// Écrit en JSON le code de l'échec, sa durée, et le nom lu ensuite par le même pool.

const PACKAGES = {
  'deb-gzip': () => buildDeb({ controlCompression: 'gzip' }),
  'deb-zstd': () => buildDeb({ controlCompression: 'zstd' }),
  apk: () => buildApk(),
};
const STOP_AFTER_MS = 300;

const [dir = '', kind = '', trap = '', cause = ''] = process.argv.slice(2);
const bytes = PACKAGES[kind as keyof typeof PACKAGES]();

function target(extension: string): AnalysisTarget {
  const path = join(dir, `paquet.${extension}`);
  writeFileSync(path, bytes);
  return { format: kind === 'apk' ? 'apk' : 'deb', path, size: bytes.length, limits: DEFAULT_LIMITS };
}

function stopOptions(): AnalysisOptions {
  if (cause === 'timeout') return { deadlineMs: STOP_AFTER_MS };
  if (cause === 'abort') return { signal: AbortSignal.timeout(STOP_AFTER_MS) };
  return {};
}

const pool = new WorkerPool({
  size: 1,
  maxQueued: 4,
  deadlineMs: 20_000,
  heapMb: 64,
  script: { url: new URL('./wide-window-worker.ts', import.meta.url), execArgv: ['--import', 'tsx'] },
});
// Worker déjà démarré : l'arrêt tombe pendant la création du flux, pas pendant le chargement du script.
const { name } = await pool.parse(target('sain'));
const started = Date.now();
const error: unknown = await pool.parse(target(trap), stopOptions()).catch((caught: unknown) => caught);
const elapsedMs = Date.now() - started;
const reused = await pool.parse(target('sain'));
await pool.close();
const { code } = error as { code?: unknown };
process.stdout.write(JSON.stringify({ code, elapsedMs, reused: reused.name === name }));
