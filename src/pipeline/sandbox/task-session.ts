import type { Worker } from 'node:worker_threads';
import { LockmasterError } from '#domain/errors.js';
import { FormatError, type FormatErrorCode } from '#formats/common/errors.js';
import { AsyncQueue, ChunkChannel } from './channels.js';
import { readWorkerMessage } from './protocol.js';
import type { TaskMessage, WorkerMessage } from './protocol.types.js';
import type { InnerStreamConsumer } from './types.js';

// Une tâche confiée à un worker, vue du fil principal : envoi de la demande, lecture des réponses,
// diffusion des flux internes au lecteur de l'appelant. Toute réponse inattendue, tout arrêt du worker
// et toute erreur du lecteur font échouer la tâche (fail closed) ; seul un échec rendu par le worker
// lui-même le laisse réutilisable.

type FinalMessage = Extract<WorkerMessage, { type: 'parsed' } | { type: 'inspected' }>;

const FORMAT_CODES: ReadonlySet<string> = new Set<FormatErrorCode>([
  'FORMAT_TRUNCATED',
  'FORMAT_INVALID',
  'FORMAT_LIMIT_EXCEEDED',
  'FORMAT_UNSUPPORTED_COMPRESSION',
  'FORMAT_CORRUPT_STREAM',
  'FORMAT_ABORTED',
]);

const protocolError = () => new LockmasterError('ANALYSIS_PROTOCOL', 'réponse inattendue du worker d analyse');

function failureError(message: Extract<WorkerMessage, { type: 'failed' }>): LockmasterError {
  if (FORMAT_CODES.has(message.code)) return new FormatError(message.code as FormatErrorCode, message.message);
  return new LockmasterError(message.code, message.message);
}

export class TaskSession {
  readonly #worker: Worker;
  readonly #consume: InnerStreamConsumer | undefined;
  readonly #queue = new AsyncQueue<WorkerMessage>();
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

  /** Échec imposé de l'extérieur (échéance, annulation) ou constaté (worker arrêté). */
  fail(error: unknown): void {
    this.#queue.fail(error);
    this.#channel?.fail(error);
  }

  async run(task: TaskMessage): Promise<FinalMessage> {
    this.#worker.on('message', this.#onMessage);
    this.#worker.on('error', this.#onError);
    this.#worker.on('exit', this.#onExit);
    this.#worker.on('messageerror', this.#onMessageError);
    try {
      this.#worker.postMessage(task);
      return await this.#drive();
    } finally {
      this.#worker.off('message', this.#onMessage);
      this.#worker.off('error', this.#onError);
      this.#worker.off('exit', this.#onExit);
      this.#worker.off('messageerror', this.#onMessageError);
    }
  }

  async #drive(): Promise<FinalMessage> {
    for (;;) {
      const message = await this.#queue.next();
      if (message.type === 'parsed' || message.type === 'inspected') {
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

  /** Remet un flux au lecteur, qui doit le lire en entier avant que la tâche continue. */
  async #relayStream(name: string): Promise<void> {
    if (this.#consume === undefined) throw protocolError();
    const channel = new ChunkChannel(() => this.#worker.postMessage({ type: 'credit' } satisfies TaskMessage));
    this.#channel = channel;
    const reading = this.#consume(name, channel);
    // Un lecteur en erreur débloque l'attente des messages (le worker attend peut-être un crédit).
    reading.catch((error: unknown) => this.fail(error));
    for (;;) {
      const message = await this.#queue.next();
      if (message.type === 'chunk') {
        channel.push(message.data);
        continue;
      }
      if (message.type === 'stream-end') break;
      const error = message.type === 'failed' ? failureError(message) : protocolError();
      if (message.type === 'failed') this.#reusable = true;
      channel.fail(error);
      throw error;
    }
    channel.end();
    await reading;
    this.#channel = undefined;
    if (!channel.fullyRead) throw new LockmasterError('ANALYSIS_STREAM_ABANDONED', 'flux interne non lu en entier');
  }
}
