import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { Logger } from '#log';

// Délai de réception du corps, par requête (docs/02 §3.6). Il est absolu : un client qui envoie un octet de
// temps en temps ne le repousse pas. Il est posé avant le routage, donc aussi sur une route inconnue ou une
// URL illisible. Seule une route `longBody` le lève, une fois l'appelant autorisé (src/http/server.ts) :
// `http.request_timeout`, appliqué par Node à toute requête, la borne alors.

/** Un corps ordinaire fait au plus 1 Mio : 15 s suffisent à une liaison de 600 kbit/s. */
const BODY_TIMEOUT_MS = 15_000;

/** Même réponse que celle de Node pour ses propres délais : sans corps, connexion fermée. */
const TIMEOUT_RESPONSE = 'HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n';

export class BodyDeadlines {
  readonly #timers = new WeakMap<IncomingMessage, NodeJS.Timeout>();
  readonly #logger: Logger;

  constructor(logger: Logger) {
    this.#logger = logger;
  }

  /** Borne chaque requête du serveur, avant que le routeur ne la reçoive. */
  watch(server: Server): void {
    server.prependListener('request', (request, response) => this.#start(request, response));
  }

  /** Lève le délai court d'une requête autorisée à durer (`longBody`). */
  lift(request: IncomingMessage): void {
    clearTimeout(this.#timers.get(request));
    this.#timers.delete(request);
  }

  #start(request: IncomingMessage, response: ServerResponse): void {
    const timer = setTimeout(() => this.#expire(request, response), BODY_TIMEOUT_MS);
    this.#timers.set(request, timer);
    request.once('close', () => this.lift(request));
  }

  #expire(request: IncomingMessage, response: ServerResponse): void {
    // Corps entièrement reçu : la durée du traitement n'est pas bornée ici.
    if (request.complete) return;
    const { socket } = request;
    const context = { method: request.method, ip: socket.remoteAddress };
    this.#logger.info({ event: 'http.body_timeout', ...context }, 'request body too slow');
    // Une réponse en attente derrière une autre (requêtes enchaînées) n'a pas encore de socket : écrire
    // couperait la réponse en cours.
    const canAnswer = !response.headersSent && response.socket !== null;
    if (canAnswer) socket.write(TIMEOUT_RESPONSE);
    socket.destroy();
  }
}
