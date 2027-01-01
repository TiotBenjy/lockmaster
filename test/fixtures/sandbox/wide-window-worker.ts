import { getHeapStatistics } from 'node:v8';
import { parentPort, resourceLimits } from 'node:worker_threads';
import { createGunzip, createZstdDecompress } from 'node:zlib';
import { startAnalysisWorker } from '#pipeline/sandbox/handler.js';
import type { TaskMessage } from '#pipeline/sandbox/protocol.types.js';

// Worker d'analyse dont la création d'un flux zlib ou zstd, d'ordinaire de quelques microsecondes, est élargie entre
// la construction de l'objet natif et son initialisation (nodejs/node#67485). Selon l'extension du chemin, elle dure
// (`.slow`) ou elle alloue plus que le tas restant (`.greedy`). `.loop` boucle sans fin ; `.churn` crée des flux sans
// fin, sans jamais rendre la main. Sinon l'analyse est normale.

const CREATION_MS = 1500;
const CHURN_CREATION_MS = 50;
const MIB = 1024 * 1024;

interface NativeHandle {
  init(...args: unknown[]): unknown;
}

const port = parentPort;
if (port === null) throw new Error('hors worker');

let insideCreation: () => void = () => undefined;

/** `_handle` : objet natif du flux, dont la classe est commune à tous ceux du même moteur. */
function widenCreation(stream: unknown): void {
  const prototype = Object.getPrototypeOf((stream as { _handle: NativeHandle })._handle) as NativeHandle;
  const init = prototype.init;
  prototype.init = function (this: NativeHandle, ...args: unknown[]) {
    insideCreation();
    return init.apply(this, args);
  };
}

const sleep = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** Ce qu'un paquet aux métadonnées volumineuses garderait en mémoire pendant toute la tâche. */
const hoard: number[][] = [];

function hoardUntil(freeMib: number): void {
  const limit = (resourceLimits.maxOldGenerationSizeMb ?? 0) * MIB;
  while (limit - getHeapStatistics().used_heap_size > freeMib * MIB) hoard.push(new Array(1000).fill(hoard.length));
}

function exhaustHeap(): void {
  for (;;) hoard.push(new Array(10_000).fill(1));
}

function prepare(message: TaskMessage): void {
  if (message.type === 'credit') return;
  if (message.target.path.endsWith('.slow')) insideCreation = () => sleep(CREATION_MS);
  if (message.target.path.endsWith('.loop')) {
    for (;;) {
      // Boucle sans fin, hors de toute création de flux.
    }
  }
  if (message.target.path.endsWith('.churn')) {
    insideCreation = () => sleep(CHURN_CREATION_MS);
    for (;;) createGunzip();
  }
  if (message.target.path.endsWith('.greedy')) {
    hoardUntil(6);
    insideCreation = exhaustHeap;
  }
}

widenCreation(createGunzip());
widenCreation(createZstdDecompress());
startAnalysisWorker({
  postMessage: (message, transfer) => port.postMessage(message, transfer ? [...transfer] : undefined),
  on: (_event, listener) => {
    port.on('message', (message: TaskMessage) => {
      prepare(message);
      listener(message);
    });
  },
});
