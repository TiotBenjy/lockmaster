import type { Worker } from 'node:worker_threads';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { FormatError, type FormatErrorCode } from '#formats/common/errors.js';
import { AsyncQueue, ChunkChannel } from './channels.js';
import { readWorkerMessage } from './protocol.js';
import type { TaskMessage, WorkerMessage } from './protocol.types.js';
import { CHUNK_WINDOW, MAX_CHUNK_BYTES } from './protocol-limits.js';
import type { InnerStreamConsumer } from './types.js';

// Une tâche confiée à un worker, vue du fil principal : envoi de la demande, lecture des réponses,
// diffusion des flux internes au lecteur de l'appelant. Toute réponse inattendue (type, résultat qui ne
// correspond pas à la demande, morceau sans crédit ou trop gros), tout arrêt du worker et toute erreur
// ou tout abandon du lecteur font échouer la tâche (fail closed) ; seul un échec rendu par le worker
// lui-même, ou un résultat conforme, le laisse réutilisable.

export type AnalysisTask = Exclude<TaskMessage, { type: 'credit' }>;
type FinalMessage = Extract<WorkerMessage, { type: 'parsed' } | { type: 'inspected' } | { type: 'rpm-inspected' }>;

function isFinal(message: WorkerMessage): message is FinalMessage {
  return message.type === 'parsed' || message.type === 'inspected' || message.type === 'rpm-inspected';
}

const FORMAT_CODES: ReadonlySet<string> = new Set<FormatErrorCode>([
  'FORMAT_TRUNCATED',
  'FORMAT_INVALID',
  'FORMAT_LIMIT_EXCEEDED',
  'FORMAT_UNSUPPORTED_COMPRESSION',
  'FORMAT_CORRUPT_STREAM',
  'FORMAT_ABORTED',
]);

const protocolError = () => new LockmasterError('ANALYSIS_PROTOCOL', 'réponse inattendue du worker d analyse');
const abandoned = () => new LockmasterError('ANALYSIS_STREAM_ABANDONED', 'flux interne non lu en entier');

function failureError(message: Extract<WorkerMessage, { type: 'failed' }>): LockmasterError {
  if (FORMAT_CODES.has(message.code)) return new FormatError(message.code as FormatErrorCode, message.message);
  return new LockmasterError(message.code, message.message);
}

function sameNames(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((name, index) => name === right[index]);
}

export class TaskSession {
  readonly #worker: Worker;
  readonly #consume: InnerStreamConsumer | undefined;
  readonly #queue = new AsyncQueue<WorkerMessage>();
  /** Flux relayés et lus en entier, dans l'ordre : la liste rendue par le worker doit être celle-ci. */
  readonly #streams: string[] = [];
  #channel: ChunkChannel | undefined;
  /** Vrai quand le worker a lui-même rendu la fin de la tâche (succès ou échec) : il peut resservir. */
  #reusable = false;

  readonly #onMessage = (value: unknown) => {
    const message = readWorkerMessage(value);
    if (message === undefined) this.fail(protocolError());
    else this.#queue.push(message);
  };
  readonly #onError = () =>
    this.fail(new LockmasterError('ANALYSIS_CRASHED', 'worker d analyse arrêté (erreur ou mémoire)'));
  readonly #onExit = () => this.fail(new LockmasterError('ANALYSIS_CRASHED', 'worker d analyse arrêté'));
  readonly #onMessageError = () => this.fail(protocolError());

  constructor(worker: Worker, consume: InnerStreamConsumer | undefined) {
    this.#worker = worker;
    this.#consume = consume;
  }

  get reusable(): boolean {
    return this.#reusable;
  }

  /** Échec imposé de l'extérieur (échéance, annulation) ou constaté (worker arrêté, lecteur parti). */
  fail(error: unknown): void {
    this.#queue.fail(error);
    this.#channel?.fail(error);
  }

  async run(task: AnalysisTask): Promise<FinalMessage> {
    this.#worker.on('message', this.#onMessage);
    this.#worker.on('error', this.#onError);
    this.#worker.on('exit', this.#onExit);
    this.#worker.on('messageerror', this.#onMessageError);
    try {
      this.#worker.postMessage(task);
      return await this.#drive(task);
    } finally {
      this.#worker.off('message', this.#onMessage);
      this.#worker.off('error', this.#onError);
      this.#worker.off('exit', this.#onExit);
      this.#worker.off('messageerror', this.#onMessageError);
    }
  }

  async #drive(task: AnalysisTask): Promise<FinalMessage> {
    for (;;) {
      const message = await this.#queue.next();
      if (isFinal(message)) {
        if (!this.#answers(task, message)) throw protocolError();
        this.#reusable = true;
        return message;
      }
      if (message.type === 'failed') {
        this.#reusable = true;
        throw failureError(message);
      }
      if (message.type !== 'stream') throw protocolError();
      await this.#relayStream(message.name);
    }
  }

  /** Le résultat répond à la demande : bon type, format et taille demandés, flux réellement relayés. */
  #answers(task: AnalysisTask, message: FinalMessage): boolean {
    const isRequested = ({ format, size }: ParsedPackage) => format === task.target.format && size === task.target.size;
    if (task.type === 'parse') return message.type === 'parsed' && isRequested(message.parsed);
    if (task.type === 'inspect-rpm') return message.type === 'rpm-inspected' && isRequested(message.report.parsed);
    return message.type === 'inspected' && sameNames(message.streams, this.#streams);
  }

  /** Remet un flux au lecteur, qui doit le lire en entier avant que la tâche continue. */
  async #relayStream(name: string): Promise<void> {
    if (this.#consume === undefined) throw protocolError();
    let pending = 0;
    let ended = false;
    const channel = new ChunkChannel(() => {
      pending -= 1;
      this.#worker.postMessage({ type: 'credit' } satisfies TaskMessage);
    });
    this.#channel = channel;
    const reading = this.#consume(name, channel);
    // Un lecteur qui échoue ou rend la main avant la fin débloque l'attente des messages : le worker
    // attend peut-être un crédit qui ne viendra plus.
    reading.then(
      () => {
        if (!ended) this.fail(abandoned());
      },
      (error: unknown) => this.fail(error),
    );
    for (;;) {
      const message = await this.#queue.next();
      if (message.type === 'stream-end') break;
      if (message.type === 'chunk') {
        pending += 1;
        const withinLimits = pending <= CHUNK_WINDOW && message.data.length <= MAX_CHUNK_BYTES;
        if (!withinLimits) throw this.#abort(channel, protocolError());
        channel.push(message.data);
        continue;
      }
      if (message.type === 'failed') {
        this.#reusable = true;
        throw this.#abort(channel, failureError(message));
      }
      throw this.#abort(channel, protocolError());
    }
    ended = true;
    channel.end();
    await reading;
    this.#channel = undefined;
    if (!channel.fullyRead) throw abandoned();
    this.#streams.push(name);
  }

  #abort(channel: ChunkChannel, error: unknown): unknown {
    channel.fail(error);
    return error;
  }
}
