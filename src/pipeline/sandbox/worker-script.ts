import type { WorkerScript } from './types.js';

// Script des workers d'analyse : depuis les sources (pnpm dev, vitest), worker.ts chargé par tsx ;
// dans le bundle, dist/analysis-worker.mjs à côté de dist/lockmaster.mjs (scripts/build.mjs).

export function defaultWorkerScript(): WorkerScript {
  const runsFromSource = import.meta.url.endsWith('.ts');
  if (runsFromSource) return { url: new URL('./worker.ts', import.meta.url), execArgv: ['--import', 'tsx'] };
  return { url: new URL('./analysis-worker.mjs', import.meta.url), execArgv: [] };
}
