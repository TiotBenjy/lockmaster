import { createConnection, type Socket } from 'node:net';
import { LockmasterError } from '#domain/errors.js';
import {
  badResponse,
  type ClamdEndpoint,
  END_OF_STREAM,
  INSTREAM_CHUNK_BYTES,
  instreamFrame,
  parseClamdAddress,
  ReplyReader,
  scanVerdict,
  signatureVersionOf,
} from './clamd-protocol.js';
import type { ClamdOptions, MalwareScanner, MalwareVerdict, SignatureVersion } from './types.js';

// Client clamd (ADR-0005, docs/04 §2.3) : une connexion par commande, socket Unix de préférence, TCP
// seulement en local ou par tunnel (SEC-14). Chaque commande a une échéance et s'annule ; une coupure,
// un délai, une annulation ou une réponse inattendue lèvent une erreur (fail closed).

export function createClamdScanner(options: ClamdOptions): MalwareScanner {
  const endpoint = parseClamdAddress(options.address);
  return {
    async scan(data, signal) {
      const connection = new ClamdConnection(endpoint, options.timeoutMs, signal);
      try {
        return await instream(connection, data, options.maxStreamBytes);
      } finally {
        connection.close();
      }
    },
    async health(signal) {
      const reply = await command(endpoint, options.timeoutMs, 'PING', signal);
      if (reply !== 'PONG') throw badResponse('ping');
    },
    async signatureVersion(signal): Promise<SignatureVersion> {
      return signatureVersionOf(await command(endpoint, options.timeoutMs, 'VERSION', signal));
    },
  };
}

async function command(endpoint: ClamdEndpoint, timeoutMs: number, name: string, signal?: AbortSignal) {
  const connection = new ClamdConnection(endpoint, timeoutMs, signal);
  try {
    await connection.write(Buffer.from(`z${name}\0`, 'latin1'));
    return await connection.reply;
  } finally {
    connection.close();
  }
}

/** Envoie le flux en morceaux `zINSTREAM`, s'arrête à une réponse anticipée de clamd, rend le verdict. */
async function instream(
  connection: ClamdConnection,
  data: AsyncIterable<Uint8Array>,
  maxStreamBytes: number,
): Promise<MalwareVerdict> {
  await connection.write(Buffer.from('zINSTREAM\0', 'latin1'));
  const source = data[Symbol.asyncIterator]();
  let total = 0;
  try {
    for (;;) {
      // clamd répond avant la fin quand il refuse le flux (taille) : son verdict prime. Testé avant la
      // lecture : face à une source toujours prête, l'attente ci-dessous la donnerait gagnante.
      connection.throwIfFailed();
      if (connection.replied) break;
      // L'attente du morceau suivant cède à la fin de la connexion (échéance, annulation, coupure,
      // réponse anticipée) : une source bloquée ne retient pas l'analyse.
      const next = await nextOrSettled(source, connection);
      connection.throwIfFailed();
      if (next === CONNECTION_SETTLED || next.done === true) break;
      total += next.value.length;
      if (total > maxStreamBytes) {
        throw new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'flux plus grand que scanners.clamav.max_stream_bytes');
      }
      await sendChunk(connection, next.value);
    }
  } finally {
    closeQuietly(source);
  }
  const replyBeforeEnd = connection.replied;
  if (!replyBeforeEnd) await connection.write(END_OF_STREAM);
  const verdict = scanVerdict(await connection.reply);
  // Un verdict rendu avant la fin du flux ne porte pas sur tout le flux : jamais « propre ».
  if (replyBeforeEnd && verdict.status === 'clean') throw badResponse('verdict avant la fin du flux');
  return verdict;
}

const CONNECTION_SETTLED = Symbol('connexion terminée');

/**
 * Morceau suivant de la source, ou CONNECTION_SETTLED si la connexion se termine avant. L'écouteur est
 * retiré à chaque morceau : rien ne s'accumule sur un flux de plusieurs Gio.
 */
function nextOrSettled(
  source: AsyncIterator<Uint8Array>,
  connection: ClamdConnection,
): Promise<IteratorResult<Uint8Array> | typeof CONNECTION_SETTLED> {
  return new Promise((resolve, reject) => {
    const stopListening = connection.onSettled(() => resolve(CONNECTION_SETTLED));
    source.next().then(
      (result) => {
        stopListening();
        resolve(result);
      },
      (error: unknown) => {
        stopListening();
        reject(error);
      },
    );
  });
}

async function sendChunk(connection: ClamdConnection, chunk: Uint8Array): Promise<void> {
  for (let offset = 0; offset < chunk.length; offset += INSTREAM_CHUNK_BYTES) {
    await connection.write(instreamFrame(chunk.subarray(offset, offset + INSTREAM_CHUNK_BYTES)));
  }
}

/** Ferme la source sans l'attendre : une source bloquée ne doit pas retenir la fin de l'analyse. */
function closeQuietly(source: AsyncIterator<Uint8Array>): void {
  try {
    const closing = source.return?.();
    closing?.catch(() => undefined);
  } catch {
    // ignoré : la source est abandonnée, son erreur de fermeture n'a plus de destinataire
  }
}

const unavailable = (reason: string) => new LockmasterError('CLAMAV_UNAVAILABLE', `clamd injoignable (${reason})`);

/** Une connexion à clamd : écriture avec contre-pression, réponse unique, échéance et annulation. */
class ClamdConnection {
  readonly reply: Promise<string>;
  readonly #socket: Socket;
  readonly #reader = new ReplyReader();
  readonly #timer: NodeJS.Timeout;
  readonly #signal: AbortSignal | undefined;
  /** Attentes à réveiller à la réponse ou à l'échec ; chacune se retire elle-même. */
  readonly #settleListeners = new Set<() => void>();
  #failure: unknown;
  #replied = false;
  #resolve: (reply: string) => void = () => undefined;
  #reject: (error: unknown) => void = () => undefined;
  readonly #onAbort = () => this.#fail(new LockmasterError('CLAMAV_ABORTED', 'analyse annulée'));

  constructor(endpoint: ClamdEndpoint, timeoutMs: number, signal: AbortSignal | undefined) {
    this.reply = new Promise<string>((resolve, reject) => {
      this.#resolve = resolve;
      this.#reject = reject;
    });
    // L'appelant peut échouer avant d'attendre la réponse (source en erreur) : pas de rejet non traité.
    this.reply.catch(() => undefined);
    this.#socket =
      endpoint.kind === 'unix'
        ? createConnection({ path: endpoint.path })
        : createConnection({ host: endpoint.host, port: endpoint.port });
    this.#timer = setTimeout(
      () => this.#fail(new LockmasterError('CLAMAV_TIMEOUT', 'clamd ne répond pas dans le délai')),
      timeoutMs,
    );
    this.#signal = signal;
    signal?.addEventListener('abort', this.#onAbort, { once: true });
    if (signal?.aborted) this.#onAbort();
    this.#socket.on('data', (chunk: Buffer) => this.#receive(chunk));
    this.#socket.on('error', (error: NodeJS.ErrnoException) => this.#fail(unavailable(error.code ?? 'erreur')));
    this.#socket.on('close', () => this.#fail(unavailable('connexion fermée sans réponse')));
  }

  get replied(): boolean {
    return this.#replied;
  }

  throwIfFailed(): void {
    if (this.#failure !== undefined) throw this.#failure;
  }

  /** Appelle `listener` à la réponse ou à l'échec (tout de suite si c'est déjà le cas) ; rend son retrait. */
  onSettled(listener: () => void): () => void {
    if (this.#replied || this.#failure !== undefined) {
      listener();
      return () => undefined;
    }
    this.#settleListeners.add(listener);
    return () => {
      this.#settleListeners.delete(listener);
    };
  }

  /** Écrit des octets ; attend que le tampon se vide si le socket le demande. */
  async write(bytes: Uint8Array): Promise<void> {
    this.throwIfFailed();
    if (this.#replied) return;
    if (this.#socket.write(bytes)) return;
    // Tampon plein : reprise au vidage, ou dès que clamd a répondu (plus rien à envoyer) ou échoué.
    await new Promise<void>((resolve) => {
      let stopListening = () => {};
      const wake = () => {
        this.#socket.off('drain', wake);
        stopListening();
        resolve();
      };
      this.#socket.on('drain', wake);
      stopListening = this.onSettled(wake);
    });
    this.throwIfFailed();
  }

  close(): void {
    clearTimeout(this.#timer);
    this.#signal?.removeEventListener('abort', this.#onAbort);
    this.#socket.destroy();
    this.#fail(new LockmasterError('CLAMAV_ABORTED', 'connexion fermée'));
  }

  #receive(chunk: Buffer): void {
    if (this.#replied || this.#failure !== undefined) return;
    try {
      const reply = this.#reader.push(chunk);
      if (reply === undefined) return;
      this.#replied = true;
      clearTimeout(this.#timer);
      this.#resolve(reply);
      this.#wakeListeners();
    } catch (error) {
      this.#fail(error);
    }
  }

  /** Première erreur seulement ; sans effet une fois la réponse reçue. */
  #fail(error: unknown): void {
    if (this.#replied || this.#failure !== undefined) return;
    this.#failure = error;
    clearTimeout(this.#timer);
    this.#socket.destroy();
    this.#reject(error);
    this.#wakeListeners();
  }

  #wakeListeners(): void {
    const listeners = [...this.#settleListeners];
    this.#settleListeners.clear();
    for (const listener of listeners) listener();
  }
}
