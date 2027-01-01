import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { Socket } from 'node:net';
import type { Logger } from '#log';

// Délai de réception du corps, par requête (docs/02 §3.6). Il est absolu : un client qui envoie un octet de
// temps en temps ne le repousse pas. Il est posé avant le routage (route inconnue ou URL illisible comprises).
// Node répond aussi sans émettre `request`, et garde alors la connexion en lisant le reste du corps, dans deux
// cas couverts ici par leur propre événement : `Expect` inconnu (`checkExpectation`) et trop de requêtes sur
// la connexion (`dropRequest`). Relevé dans lib/_http_server.js de Node 24.22.1, à revoir à chaque version
// majeure : les autres réponses directes (en-tête Host absent, `clientError`) et CONNECT ferment la connexion ;
// `Expect: 100-continue` et `Upgrade`, sans écouteur, passent par `request`.
// Les en-têtes ne relèvent pas de ce module (`headersTimeout`, src/http/server.ts).
// Seule une route `longBody` lève ce délai, une fois l'appelant autorisé : `http.request_timeout`, appliqué par
// Node, la borne alors jusqu'à la fin de sa réponse.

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
    // Node envoie lui-même la réponse 503, après celles des requêtes précédentes encore en attente.
    server.on('dropRequest', (request) => this.#start(request));
    // Un écouteur remplace la réponse de Node : même statut, sans corps.
    server.on('checkExpectation', (request, response) => {
      this.#start(request, response);
      response.writeHead(417).end();
    });
  }

  /**
   * Lève le délai court d'une requête autorisée à durer (`longBody`), jusqu'à la fin de sa réponse : un refus
   * (type, taille, quota) rendu sans lire le corps laisse au client le délai court pour lire la réponse.
   */
  lift(request: IncomingMessage, response: ServerResponse): void {
    const { socket } = request;
    this.#clear(request);
    response.once('finish', () => {
      if (!request.complete) this.#arm(request, response, socket);
    });
  }

  #start(request: IncomingMessage, response?: ServerResponse): void {
    this.#arm(request, response, request.socket);
    request.once('close', () => this.#clear(request));
  }

  /**
   * `socket` est lu dès l'arrivée de la requête : arrêter la lecture du corps en route (`for await` interrompu par un
   * refus) ferme la requête et met `request.socket` à null, la connexion restant ouverte (destroyer, dans
   * lib/internal/streams/destroy.js de Node 24.22.1).
   */
  #arm(request: IncomingMessage, response: ServerResponse | undefined, socket: Socket): void {
    const timer = setTimeout(() => this.#expire(request, response, socket), BODY_TIMEOUT_MS);
    this.#timers.set(request, timer);
  }

  #clear(request: IncomingMessage): void {
    clearTimeout(this.#timers.get(request));
    this.#timers.delete(request);
  }

  #expire(request: IncomingMessage, response: ServerResponse | undefined, socket: Socket): void {
    // Corps entièrement reçu : la durée du traitement n'est pas bornée ici. Connexion déjà fermée : rien à couper.
    if (request.complete || socket.destroyed) return;
    const context = { method: request.method, ip: socket.remoteAddress };
    this.#logger.info({ event: 'http.body_timeout', ...context }, 'request body too slow');
    // Une réponse en attente derrière une autre (requêtes enchaînées) n'a pas encore de socket : écrire
    // couperait la réponse en cours.
    const canAnswer = response !== undefined && !response.headersSent && response.socket !== null;
    if (canAnswer) socket.write(TIMEOUT_RESPONSE);
    socket.destroy();
  }
}
