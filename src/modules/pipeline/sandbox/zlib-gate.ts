import { syncBuiltinESMExports } from 'node:module';
import { setTimeout as delay } from 'node:timers/promises';
import { getHeapStatistics } from 'node:v8';
import { isMainThread, resourceLimits, type Worker, workerData } from 'node:worker_threads';
import zlib from 'node:zlib';
import type { AnalysisWorkerData } from './zlib-gate.types.js';

// Un worker arrêté entre la construction d'un objet natif zlib et son initialisation fait abandonner TOUT le processus
// (assertion « close before init », nodejs/node#67485) : un paquet, ou un client qui coupe son envoi au bon moment,
// arrêterait l'application. Ce fichier ferme les deux voies d'arrêt :
//  - terminate() : le worker annonce chaque création dans une mémoire partagée, le fil principal attend qu'elle finisse ;
//  - tas épuisé (`resourceLimits`) : le worker s'arrête de lui-même s'il n'a plus assez de tas pour créer un flux.
// À supprimer, avec ses appels (pool.ts, handler.ts), quand la version minimale de Node contiendra le correctif
// (nodejs/node#67507, attendu dans la 24.24.1 : docs/09).

/** Bits de la mémoire partagée : un flux est en cours de création ; l'arrêt est demandé, plus aucune création. */
const CREATING = 1;
const STOPPING = 2;

const POLL_MS = 2;
/**
 * Attente maximale d'une création. Elle dure quelques microsecondes, ou une décompression synchrone d'au plus 10 Mio :
 * au-delà, le worker est perdu et il est arrêté quand même, pour que l'arrêt reste borné.
 */
const MAX_CREATION_MS = 5000;

/** Tas libre exigé avant une création, très au-dessus de ce qu'elle alloue (quelques Kio). */
const CREATION_HEAP_BYTES = 8 * 1024 * 1024;

const ZLIB_ENTRY_POINT = /^create[A-Z]|Sync$/;

type ZlibFunction = (...args: unknown[]) => unknown;

export function createZlibGate(): Int32Array<SharedArrayBuffer> {
  return new Int32Array(new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT));
}

/** Arrête un worker hors de toute création de flux, même s'il boucle sans jamais rendre la main. */
export async function terminateOutsideCreation(worker: Worker, gate: Int32Array<SharedArrayBuffer>): Promise<void> {
  Atomics.or(gate, 0, STOPPING);
  const giveUpAt = performance.now() + MAX_CREATION_MS;
  while (isCreating(gate) && isRunning(worker) && performance.now() < giveUpAt) await delay(POLL_MS);
  await worker.terminate();
}

/** Un worker mort pendant une création (arrêté de lui-même, tas épuisé) ne retire jamais son annonce. */
function isRunning(worker: Worker): boolean {
  return worker.threadId !== -1;
}

function isCreating(gate: Int32Array<SharedArrayBuffer>): boolean {
  return (Atomics.load(gate, 0) & CREATING) !== 0;
}

/** Dans un worker d'analyse : fait passer par la barrière toute fonction de node:zlib qui crée un flux. */
export function guardZlibInWorker(): void {
  if (isMainThread) throw new Error('réservé aux workers d analyse');
  const { zlibGate } = workerData as AnalysisWorkerData;
  const exports = zlib as unknown as Record<string, ZlibFunction>;
  for (const name of Object.keys(exports)) {
    const original = exports[name];
    if (original === undefined || !ZLIB_ENTRY_POINT.test(name)) continue;
    // defineProperty : les fonctions create* de node:zlib ne sont pas modifiables par affectation.
    Object.defineProperty(exports, name, {
      value: (...args: unknown[]) => createThroughGate(zlibGate, () => original(...args)),
    });
  }
  // Met à jour les imports nommés (`import { createGunzip } from 'node:zlib'`) déjà résolus dans ce worker.
  syncBuiltinESMExports();
}

function createThroughGate(gate: Int32Array<SharedArrayBuffer>, create: () => unknown): unknown {
  // Annoncer puis regarder si l'arrêt est demandé, d'un seul tenant : le fil principal voit l'annonce, ou nous l'arrêt.
  const previous = Atomics.or(gate, 0, CREATING);
  try {
    const mustStop = (previous & STOPPING) !== 0 || !hasHeapForCreation();
    // Dans un worker, exit n'arrête que lui : aucun flux n'est en création, et le pool le voit arrêté.
    if (mustStop) process.exit(1);
    return create();
  } finally {
    Atomics.and(gate, 0, ~CREATING);
  }
}

/** Compte la jeune génération avec l'ancienne : tout ce qu'elle contient peut être promu pendant la création. */
function hasHeapForCreation(): boolean {
  const limitMb = resourceLimits.maxOldGenerationSizeMb;
  if (limitMb === undefined) return true;
  return getHeapStatistics().used_heap_size + CREATION_HEAP_BYTES <= limitMb * 1024 * 1024;
}
