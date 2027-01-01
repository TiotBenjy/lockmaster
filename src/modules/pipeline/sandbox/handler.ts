import type { ContentInventory } from '#domain/content-inventory.js';
import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';
import type { ByteSource } from '#formats/common/source.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { inspectRpm, rpmInspectionReport } from '#formats/rpm/resign.js';
import { FileByteSource } from '#storage/file-source.js';
import type { TaskMessage, WorkerFailureCode, WorkerMessage } from './protocol.types.js';
import { CHUNK_WINDOW, MAX_CHUNK_BYTES } from './protocol-limits.js';
import type { AnalysisTarget } from './types.js';
import { guardZlibInWorker } from './zlib-gate.js';

// Ce qui tourne dans un worker d'analyse (docs/01 §4) : lecture du blob, parsing, décompression des
// flux internes. Aucun accès à la base, aux secrets ni au réseau (dependency-cruiser,
// `sandbox-no-secrets`). Une tâche à la fois ; les morceaux de flux partent au rythme où le fil
// principal les lit (crédits), pour que la mémoire du worker reste bornée.

export interface WorkerPort {
  postMessage(message: WorkerMessage, transfer?: readonly ArrayBuffer[]): void;
  on(event: 'message', listener: (message: TaskMessage) => void): void;
}

export function startAnalysisWorker(port: WorkerPort): void {
  guardZlibInWorker();
  const credits = new Credits();
  port.on('message', (message) => {
    if (message.type === 'credit') {
      credits.add();
      return;
    }
    credits.reset();
    void runTask(port, credits, message);
  });
}

async function runTask(port: WorkerPort, credits: Credits, task: TaskMessage): Promise<void> {
  try {
    if (task.type === 'parse') await parse(port, task.target);
    if (task.type === 'inspect') await inspect(port, credits, task.target);
    if (task.type === 'inspect-rpm') await inspectBeforeSigning(port, task.target);
  } catch (error) {
    port.postMessage(failure(error));
  }
}

function sourceOf(target: AnalysisTarget): ByteSource {
  return new FileByteSource(target.path, target.size);
}

async function parse(port: WorkerPort, target: AnalysisTarget): Promise<void> {
  const parsed = await PACKAGE_FORMATS[target.format].parse(sourceOf(target), { limits: target.limits });
  port.postMessage({ type: 'parsed', parsed });
}

/** RPM à re-signer (docs/03 §3.4) : lu en entier, payload vérifié ; le pool compare ensuite l'en-tête au fichier. */
async function inspectBeforeSigning(port: WorkerPort, target: AnalysisTarget): Promise<void> {
  const inspected = await inspectRpm(sourceOf(target), { limits: target.limits });
  port.postMessage({ type: 'rpm-inspected', report: rpmInspectionReport(inspected) });
}

async function inspect(port: WorkerPort, credits: Credits, target: AnalysisTarget): Promise<void> {
  const streams: string[] = [];
  const inventories: ContentInventory[] = [];
  const format = PACKAGE_FORMATS[target.format];
  for await (const stream of format.innerStreams(sourceOf(target), { limits: target.limits })) {
    port.postMessage({ type: 'stream', name: stream.name });
    for await (const chunk of stream.data) await sendChunk(port, credits, chunk);
    port.postMessage({ type: 'stream-end' });
    streams.push(stream.name);
    if (stream.inventory !== undefined) inventories.push(stream.inventory());
  }
  const [inventory, ...others] = inventories;
  if (inventory === undefined || others.length > 0) {
    throw new LockmasterError('ANALYSIS_FAILED', 'inventaire des fichiers absent ou multiple');
  }
  port.postMessage({ type: 'inspected', streams, inventory });
}

/** Envoie un morceau en parts d'au plus MAX_CHUNK_BYTES, chacune contre un crédit. */
async function sendChunk(port: WorkerPort, credits: Credits, chunk: Uint8Array): Promise<void> {
  for (let offset = 0; offset < chunk.length; offset += MAX_CHUNK_BYTES) {
    await credits.take();
    // Copie (pas `slice`, qui rend une vue pour un Buffer) : un morceau peut être une vue sur un tampon
    // partagé, qu'un transfert détacherait.
    const data = new Uint8Array(chunk.subarray(offset, offset + MAX_CHUNK_BYTES));
    port.postMessage({ type: 'chunk', data }, [data.buffer]);
  }
}

/** Échec rendu au fil principal : codes connus seulement, message générique pour l'inattendu. */
function failure(error: unknown): WorkerMessage {
  if (error instanceof FormatError) return { type: 'failed', code: error.code, message: error.message };
  const isKnown =
    error instanceof LockmasterError && (error.code === 'BLOB_NOT_FOUND' || error.code === 'ANALYSIS_FAILED');
  if (isKnown) return { type: 'failed', code: error.code as WorkerFailureCode, message: error.message };
  return { type: 'failed', code: 'ANALYSIS_FAILED', message: 'erreur inattendue pendant l analyse' };
}

/** Crédits d'envoi : un par morceau lu par le fil principal, `CHUNK_WINDOW` au départ de chaque tâche. */
class Credits {
  #available = CHUNK_WINDOW;
  #waiting: (() => void) | undefined;

  reset(): void {
    this.#available = CHUNK_WINDOW;
  }

  add(): void {
    this.#available += 1;
    const wake = this.#waiting;
    this.#waiting = undefined;
    wake?.();
  }

  async take(): Promise<void> {
    while (this.#available === 0) await new Promise<void>((resolve) => (this.#waiting = resolve));
    this.#available -= 1;
  }
}
