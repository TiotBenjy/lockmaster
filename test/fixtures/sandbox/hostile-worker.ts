import { parentPort } from 'node:worker_threads';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { startAnalysisWorker } from '#pipeline/sandbox/handler.js';
import type { TaskMessage } from '#pipeline/sandbox/protocol.types.js';
import { FileByteSource } from '#storage/file-source.js';

// Worker d'analyse piégé pour les tests du pool : selon l'extension du chemin demandé, il boucle sans
// fin, épuise son tas, répond hors protocole ou décrit son environnement ; sinon il analyse normalement.

const INVENTORY = {
  entries: 0,
  setuid: [],
  setgid: [],
  devices: [],
  worldWritable: [],
  capabilities: [],
  extendedAttributes: [],
  sensitivePaths: [],
  sensitiveWritable: [],
  nonRootOwned: [],
  truncated: false,
};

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
  if (path.endsWith('.wrongfinal')) {
    port?.postMessage({ type: 'inspected', streams: [], inventory: INVENTORY });
    return true;
  }
  if (path.endsWith('.streams')) {
    port?.postMessage({ type: 'inspected', streams: ['control.tar'], inventory: INVENTORY });
    return true;
  }
  if (path.endsWith('.flood')) {
    port?.postMessage({ type: 'stream', name: 'data.tar' });
    for (let index = 0; index < 32; index += 1) port?.postMessage({ type: 'chunk', data: new Uint8Array(8) });
    return true;
  }
  if (path.endsWith('.bigchunk')) {
    port?.postMessage({ type: 'stream', name: 'data.tar' });
    port?.postMessage({ type: 'chunk', data: new Uint8Array(2 * 1024 * 1024) });
    return true;
  }
  if (path.endsWith('.format')) {
    const source = new FileByteSource(path, message.target.size);
    void PACKAGE_FORMATS.deb.parse(source, { limits: DEFAULT_LIMITS }).then((parsed) => {
      port?.postMessage({ type: 'parsed', parsed: { ...parsed, format: 'rpm' } });
    });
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
