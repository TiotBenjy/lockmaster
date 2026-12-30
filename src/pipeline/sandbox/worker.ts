import { parentPort } from 'node:worker_threads';
import { startAnalysisWorker } from './handler.js';

// Point d'entrée d'un worker d'analyse (bundle distinct dist/analysis-worker.mjs, scripts/build.mjs).

if (parentPort === null) throw new Error('worker d analyse lancé hors d un worker_thread');
startAnalysisWorker(parentPort);
