import { once } from 'node:events';
import { type AddressInfo, connect, type Socket } from 'node:net';
import type { FastifyInstance } from 'fastify';

// Client TCP brut pour les limites du serveur HTTP : il choisit quand chaque octet part et son adresse
// source (127.0.0.0/8 est entièrement local sous Linux).

export class RawClient {
  readonly socket: Socket;
  #received = '';
  readonly #closed: Promise<void>;

  constructor(socket: Socket) {
    this.socket = socket;
    socket.setEncoding('latin1');
    socket.on('data', (chunk: string) => {
      this.#received += chunk;
    });
    // Une coupure par le serveur arrive sous forme de fin ou de réinitialisation : les deux ferment.
    socket.on('error', () => undefined);
    this.#closed = new Promise((resolve) => {
      socket.once('close', () => resolve());
    });
  }

  send(text: string): void {
    this.socket.write(text, 'latin1');
  }

  /** Attend que la réponse reçue contienne `text`. */
  async receive(text: string): Promise<string> {
    while (!this.#received.includes(text)) {
      if (this.socket.destroyed) throw new Error(`connexion fermée, reçu : ${this.#received}`);
      await new Promise((resolve) => setImmediate(resolve));
    }
    return this.#received;
  }

  /** Attend la fermeture de la connexion et rend tout ce qui a été reçu. */
  async closed(): Promise<string> {
    await this.#closed;
    return this.#received;
  }
}

/** Met le serveur à l'écoute sur un port libre de 127.0.0.1. */
export async function listenOnLoopback(app: FastifyInstance): Promise<number> {
  await app.listen({ host: '127.0.0.1', port: 0 });
  return (app.server.address() as AddressInfo).port;
}

export async function connectRaw(port: number, localAddress = '127.0.0.1'): Promise<RawClient> {
  const socket = connect({ host: '127.0.0.1', port, localAddress });
  const client = new RawClient(socket);
  await once(socket, 'connect');
  return client;
}

/** En-têtes d'un POST JSON qui annonce `length` octets, sans son corps. */
export function postHeaders(path: string, length: number, headers: readonly string[] = []): string {
  const lines = [`POST ${path} HTTP/1.1`, 'Host: lockmaster', 'Content-Type: application/json', ...headers];
  return `${lines.join('\r\n')}\r\nContent-Length: ${length}\r\n\r\n`;
}
