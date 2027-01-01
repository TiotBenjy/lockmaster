import type { Server } from 'node:http';
import { BlockList, isIPv4 } from 'node:net';
import type { Logger } from '#log';
import { clientOf, plainAddress } from '#net/client-address.js';

// Connexions TCP simultanées par client (docs/02 §3.6) : sans cette limite, un seul client occuperait
// toutes les connexions du serveur. Les proxys inverses déclarés (`http.trusted_proxies`) sont exemptés :
// leurs connexions portent le trafic de tous les clients, et c'est au proxy de limiter chacun d'eux.

interface ConnectionLimiterOptions {
  maxPerClient: number;
  trustedProxies: readonly string[];
  logger: Logger;
}

/** Ce que la limite utilise d'un socket accepté. */
interface AcceptedSocket {
  readonly remoteAddress?: string | undefined;
  once(event: 'close', listener: () => void): unknown;
  destroy(): unknown;
}

interface ClientConnections {
  open: number;
  /** Refus déjà journalisé : une ligne par épisode, pas une par connexion refusée. */
  refusalLogged: boolean;
}

function familyOf(address: string): 'ipv4' | 'ipv6' {
  return isIPv4(address) ? 'ipv4' : 'ipv6';
}

function proxyList(trustedProxies: readonly string[]): BlockList {
  const list = new BlockList();
  for (const entry of trustedProxies) {
    const [address = '', prefix] = entry.split('/');
    if (prefix === undefined) list.addAddress(address, familyOf(address));
    else list.addSubnet(address, Number(prefix), familyOf(address));
  }
  return list;
}

export class ConnectionLimiter {
  /** Clients connectés seulement : au plus une entrée par connexion ouverte, retirée à la dernière fermeture. */
  readonly #clients = new Map<string, ClientConnections>();
  readonly #maxPerClient: number;
  readonly #proxies: BlockList;
  readonly #logger: Logger;

  constructor(options: ConnectionLimiterOptions) {
    this.#maxPerClient = options.maxPerClient;
    this.#proxies = proxyList(options.trustedProxies);
    this.#logger = options.logger;
  }

  watch(server: Server): void {
    server.on('connection', (socket) => this.admit(socket));
  }

  /** Compte la connexion, ou la ferme si son client en a déjà trop. */
  admit(socket: AcceptedSocket): void {
    // Sans adresse, le client est déjà parti.
    if (socket.remoteAddress === undefined) {
      socket.destroy();
      return;
    }
    const address = plainAddress(socket.remoteAddress);
    if (this.#proxies.check(address, familyOf(address))) return;

    const client = clientOf(address);
    const connections = this.#clients.get(client) ?? { open: 0, refusalLogged: false };
    if (connections.open >= this.#maxPerClient) {
      this.#logRefusal(client, connections);
      socket.destroy();
      return;
    }
    connections.open += 1;
    this.#clients.set(client, connections);
    socket.once('close', () => this.#release(client, connections));
  }

  #release(client: string, connections: ClientConnections): void {
    connections.open -= 1;
    if (connections.open === 0) this.#clients.delete(client);
  }

  #logRefusal(client: string, connections: ClientConnections): void {
    if (connections.refusalLogged) return;
    connections.refusalLogged = true;
    const context = { client, max: this.#maxPerClient };
    this.#logger.warn({ event: 'http.connection_refused', ...context }, 'too many connections from one client');
  }
}
