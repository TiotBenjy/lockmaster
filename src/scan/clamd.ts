import { once } from 'node:events';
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
  let total = 0;
  for await (const chunk of data) {
    total += chunk.length;
    if (total > maxStreamBytes) {
      throw new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'flux plus grand que scanners.clamav.max_stream_bytes');
    }
    // clamd répond avant la fin quand il refuse le flux (taille) : son verdict prime.
    if (connection.replied) break;
    for (let offset = 0; offset < chunk.length; offset += INSTREAM_CHUNK_BYTES) {
      await connection.write(instreamFrame(chunk.subarray(offset, offset + INSTREAM_CHUNK_BYTES)));
    }
  }
  const replyBeforeEnd = connection.replied;
  if (!replyBeforeEnd) await connection.write(END_OF_STREAM);
  const verdict = scanVerdict(await connection.reply);
  // Un verdict rendu avant la fin du flux ne porte pas sur tout le flux : jamais « propre ».
  if (replyBeforeEnd && verdict.status === 'clean') throw badResponse('verdict avant la fin du flux');
  return verdict;
}

const unavailable = (reason: string) => new LockmasterError('CLAMAV_UNAVAILABLE', `clamd injoignable (${reason})`);

/** Une connexion à clamd : écriture avec contre-pression, réponse unique, échéance et annulation. */
class ClamdConnection {
  readonly reply: Promise<string>;
  readonly #socket: Socket;
  readonly #reader = new ReplyReader();
  readonly #timer: NodeJS.Timeout;
  readonly #signal: AbortSignal | undefined;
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

  /** Écrit des octets ; attend que le tampon se vide si le socket le demande. */
  async write(bytes: Uint8Array): Promise<void> {
    if (this.#failure !== undefined) throw this.#failure;
    if (this.#replied) return;
    if (this.#socket.write(bytes)) return;
    // Tampon plein : reprise au vidage, ou dès que clamd a répondu (plus rien à envoyer) ou échoué.
    const drained = once(this.#socket, 'drain').then(() => undefined);
    await Promise.race([drained, this.reply.then(() => undefined)]);
    if (this.#failure !== undefined) throw this.#failure;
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
  }
}
