import { parentPort } from 'node:worker_threads';
import { startAnalysisWorker } from '#pipeline/sandbox/handler.js';
import type { TaskMessage } from '#pipeline/sandbox/protocol.types.js';

// Worker d'analyse piégé pour les tests du pool : selon l'extension du chemin demandé, il boucle sans
// fin, épuise son tas, répond hors protocole ou décrit son environnement ; sinon il analyse normalement.

const port = parentPort;
if (port === null) throw new Error('hors worker');

function hostile(message: TaskMessage): boolean {
  if (message.type === 'credit') return false;
  const path = message.target.path;
  if (path.endsWith('.loop')) {
    for (;;) {
      // Boucle sans fin, sans jamais rendre la main à la boucle d'événements.
    }
  }
  if (path.endsWith('.oom')) {
    const hoard: number[][] = [];
    for (;;) hoard.push(new Array(1_000_000).fill(1));
  }
  if (path.endsWith('.garbage')) {
    port?.postMessage({ type: 'surprise' });
    return true;
  }
  if (path.endsWith('.env')) {
    port?.postMessage({ type: 'failed', code: 'ANALYSIS_FAILED', message: `env:${Object.keys(process.env).length}` });
    return true;
  }
  return false;
}

startAnalysisWorker({
  postMessage: (message, transfer) => port.postMessage(message, transfer ? [...transfer] : undefined),
  on: (_event, listener) => {
    port.on('message', (message: TaskMessage) => {
      if (!hostile(message)) listener(message);
    });
  },
});
