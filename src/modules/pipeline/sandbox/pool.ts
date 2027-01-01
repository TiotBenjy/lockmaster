import { Worker } from 'node:worker_threads';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { inspectedRpmFromAnalysisWorker } from '#formats/rpm/inspected-rpm-from-worker.js';
import type { InspectedRpm } from '#formats/rpm/resign.types.js';
import { FileByteSource } from '#storage/file-source.js';
import { type AnalysisTask, TaskSession } from './task-session.js';
import type {
  AnalysisOptions,
  AnalysisTarget,
  InnerStreamConsumer,
  InspectionResult,
  PackageAnalyzer,
  RpmInspector,
  WorkerPoolOptions,
  WorkerScript,
} from './types.js';
import { defaultWorkerScript } from './worker-script.js';
import { createZlibGate, terminateOutsideCreation } from './zlib-gate.js';
import type { AnalysisWorkerData } from './zlib-gate.types.js';

// Pool de worker_threads pour l'analyse des paquets non fiables (docs/01 §4). Chaque worker a un tas
// borné (`resourceLimits`) et chaque tâche une échéance : un paquet qui épuise la mémoire ou boucle
// fait terminer son worker, la tâche échoue (ANALYSIS_CRASHED ou ANALYSIS_TIMEOUT, le paquet passe en
// `error`) et un nouveau worker est créé à la tâche suivante. Le fil principal reste disponible. La file
// d'attente est bornée (ANALYSIS_BUSY au-delà) et l'échéance court à partir de l'obtention d'un worker.
//
// Limite connue (docs/09, M4) : les ArrayBuffer (dictionnaire xz, tableau BWT de bzip2) et la mémoire
// native de zstd échappent à `resourceLimits` ; les limites des décodeurs (limits.ts) les bornent, et
// `size` se dimensionne en conséquence.

/** Tas de la jeune génération et pile : petits et fixes, l'essentiel de la mémoire est dans `heapMb`. */
const YOUNG_GENERATION_MB = 32;
const STACK_MB = 4;

export class WorkerPool implements PackageAnalyzer, RpmInspector {
  readonly #options: WorkerPoolOptions;
  readonly #idle: AnalysisSlot[] = [];
  readonly #waiting: Array<{ resolve: (slot: AnalysisSlot) => void; reject: (error: unknown) => void }> = [];
  #closed = false;

  constructor(options: WorkerPoolOptions) {
    if (!Number.isSafeInteger(options.size) || options.size < 1) throw new RangeError('taille de pool invalide');
    if (!Number.isSafeInteger(options.maxQueued) || options.maxQueued < 0) {
      throw new RangeError('file d attente invalide');
    }
    this.#options = options;
    const script = options.script ?? defaultWorkerScript();
    for (let index = 0; index < options.size; index += 1) this.#idle.push(new AnalysisSlot(script, options.heapMb));
  }

  async parse(target: AnalysisTarget, options: AnalysisOptions = {}): Promise<ParsedPackage> {
    const result = await this.#run({ type: 'parse', target }, undefined, options);
    if (result.type !== 'parsed') throw new LockmasterError('ANALYSIS_PROTOCOL', 'réponse inattendue du worker');
    return result.parsed;
  }

  async inspect(
    target: AnalysisTarget,
    consume: InnerStreamConsumer,
    options: AnalysisOptions = {},
  ): Promise<InspectionResult> {
    const result = await this.#run({ type: 'inspect', target }, consume, options);
    if (result.type !== 'inspected') throw new LockmasterError('ANALYSIS_PROTOCOL', 'réponse inattendue du worker');
    // La session a vérifié que cette liste est celle des flux relayés et lus en entier.
    return { streams: result.streams, inventory: result.inventory };
  }

  async inspectRpm(target: AnalysisTarget, options: AnalysisOptions = {}): Promise<InspectedRpm> {
    if (target.format !== 'rpm') throw new LockmasterError('ANALYSIS_FAILED', 'inspection réservée aux RPM');
    const result = await this.#run({ type: 'inspect-rpm', target }, undefined, options);
    if (result.type !== 'rpm-inspected') {
      throw new LockmasterError('ANALYSIS_PROTOCOL', 'réponse inattendue du worker');
    }
    const parseOptions = options.signal === undefined ? {} : { signal: options.signal };
    const source = new FileByteSource(target.path, target.size);
    return inspectedRpmFromAnalysisWorker(source, result.report, { limits: target.limits, ...parseOptions });
  }

  /** Refuse les tâches suivantes et termine les workers inoccupés ; les autres le sont à leur fin. */
  async close(): Promise<void> {
    this.#closed = true;
    for (const waiter of this.#waiting.splice(0)) waiter.reject(poolClosed());
    await Promise.all(this.#idle.map((slot) => slot.terminate()));
  }

  async #run(task: AnalysisTask, consume: InnerStreamConsumer | undefined, options: AnalysisOptions) {
    const slot = await this.#acquire(options.signal);
    try {
      return await slot.run(task, consume, this.#deadlineOf(options), options.signal);
    } finally {
      await this.#release(slot);
    }
  }

  /** Échéance de la tâche : la sienne si elle est plus courte que celle du pool. */
  #deadlineOf(options: AnalysisOptions): number {
    if (options.deadlineMs === undefined) return this.#options.deadlineMs;
    return Math.min(this.#options.deadlineMs, options.deadlineMs);
  }

  #acquire(signal: AbortSignal | undefined): Promise<AnalysisSlot> {
    if (this.#closed) return Promise.reject(poolClosed());
    signal?.throwIfAborted();
    const idle = this.#idle.pop();
    if (idle !== undefined) return Promise.resolve(idle);
    if (this.#waiting.length >= this.#options.maxQueued) {
      return Promise.reject(new LockmasterError('ANALYSIS_BUSY', 'trop d analyses en attente'));
    }
    return new Promise((resolve, reject) => {
      const waiter = { resolve, reject };
      this.#waiting.push(waiter);
      signal?.addEventListener(
        'abort',
        () => {
          const position = this.#waiting.indexOf(waiter);
          if (position >= 0) this.#waiting.splice(position, 1);
          reject(signal.reason);
        },
        { once: true },
      );
    });
  }

  async #release(slot: AnalysisSlot): Promise<void> {
    if (this.#closed) {
      await slot.terminate();
      return;
    }
    const next = this.#waiting.shift();
    if (next === undefined) this.#idle.push(slot);
    else next.resolve(slot);
  }
}

const poolClosed = () => new LockmasterError('ANALYSIS_POOL_CLOSED', 'pool d analyse arrêté');

/** Place du pool : un worker créé à la demande, remplacé après tout échec qu'il n'a pas rendu lui-même. */
class AnalysisSlot {
  readonly #script: WorkerScript;
  readonly #heapMb: number;
  #worker: Worker | undefined;
  /** Celle du worker en place : chaque worker a la sienne. */
  #zlibGate = createZlibGate();

  constructor(script: WorkerScript, heapMb: number) {
    this.#script = script;
    this.#heapMb = heapMb;
  }

  async run(
    task: AnalysisTask,
    consume: InnerStreamConsumer | undefined,
    deadlineMs: number,
    signal: AbortSignal | undefined,
  ) {
    this.#worker ??= this.#spawn();
    const session = new TaskSession(this.#worker, consume);
    const timer = setTimeout(
      () => session.fail(new LockmasterError('ANALYSIS_TIMEOUT', 'analyse plus longue que son échéance')),
      deadlineMs,
    );
    const onAbort = () => session.fail(signal?.reason);
    signal?.addEventListener('abort', onAbort, { once: true });
    // Annulé entre la remise de la place et ici : l'écouteur ne se déclencherait jamais.
    if (signal?.aborted) onAbort();
    try {
      return await session.run(task);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (!session.reusable) await this.terminate();
    }
  }

  async terminate(): Promise<void> {
    const worker = this.#worker;
    this.#worker = undefined;
    if (worker !== undefined) await terminateOutsideCreation(worker, this.#zlibGate);
  }

  /** Aucun environnement transmis : le worker n'hérite d'aucune variable (secrets éventuels compris). */
  #spawn(): Worker {
    this.#zlibGate = createZlibGate();
    const worker = new Worker(this.#script.url, {
      execArgv: [...this.#script.execArgv],
      env: {},
      workerData: { zlibGate: this.#zlibGate } satisfies AnalysisWorkerData,
      resourceLimits: {
        maxOldGenerationSizeMb: this.#heapMb,
        maxYoungGenerationSizeMb: YOUNG_GENERATION_MB,
        stackSizeMb: STACK_MB,
      },
    });
    // Un worker inoccupé qui s'arrête (erreur hors tâche) est oublié : le suivant sera recréé.
    worker.on('exit', () => {
      if (this.#worker === worker) this.#worker = undefined;
    });
    worker.on('error', () => undefined);
    return worker;
  }
}
