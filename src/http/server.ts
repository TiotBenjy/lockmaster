import { randomUUID } from 'node:crypto';
import helmet from '@fastify/helmet';
import Fastify, { type FastifyBaseLogger, type FastifyInstance } from 'fastify';
import type { Deps } from '#app';
import type { ApiAccess } from '#auth/api-access.types.js';
import type { WebAccess } from '#auth/web-access.types.js';
import { registerAuthorization } from './authorize.js';
import { BodyDeadlines } from './body-deadline.js';
import { ConnectionLimiter } from './connection-limit.js';
import { registerCsrfProtection } from './csrf.js';
import { registerErrorHandlers, sendError } from './errors.js';
import { assertRepositoryScope, assertRouteDeclared, type RouteDeclaration } from './route-guard.js';
import { applyBaselineHeaders, applyCommonHeaders, CSP_DIRECTIVES } from './security-headers.js';

// Serveur HTTP de l'application (API, UI d'administration, sondes). Il ne sert aucun fichier de
// dépôt (ADR-0008). En-têtes de sécurité : docs/02 §3.6 ; CSP stricte d'ADR-0004.

declare module 'fastify' {
  interface FastifyContextConfig extends RouteDeclaration {}
}

export interface ServerOptions {
  /** Vérifications de /readyz (base, boucle d'événements...) : toutes doivent renvoyer true. */
  readinessChecks?: ReadonlyArray<() => boolean>;
  /** Contrôle d'accès de l'API ; absent, toute route non publique répond 401. */
  access?: ApiAccess;
  /** Contrôle d'accès de l'interface web (hors /api/v1) ; absent, toute route non publique répond 401. */
  webAccess?: WebAccess;
  /** Enregistrement de routes supplémentaires (après les plugins de sécurité). */
  register?: (instance: FastifyInstance) => void | Promise<void>;
}

const DEFAULT_BODY_LIMIT = 1024 * 1024;
const MAX_CONNECTIONS = 1024;
/** Un huitième du total : plusieurs postes derrière une même adresse (NAT) passent, un seul ne sature pas. */
const MAX_CONNECTIONS_PER_CLIENT = 128;
const HEADERS_TIMEOUT_MS = 30_000;
/** Node ne contrôle ses délais qu'à cet intervalle : avec ses 30 s par défaut, les en-têtes tiendraient 60 s. */
const TIMEOUT_CHECK_INTERVAL_MS = 1_000;

function createFastify(deps: Deps, hsts: boolean): FastifyInstance {
  const { http } = deps.config;
  const app = Fastify({
    // pino est un FastifyBaseLogger ; le type précis de pino ne doit pas fuir dans FastifyInstance.
    loggerInstance: deps.logger as FastifyBaseLogger,
    genReqId: () => randomUUID(),
    requestIdHeader: false,
    trustProxy: http.trusted_proxies.length > 0 ? [...http.trusted_proxies] : false,
    bodyLimit: DEFAULT_BODY_LIMIT,
    http: { connectionsCheckingInterval: TIMEOUT_CHECK_INTERVAL_MS },
    requestTimeout: http.request_timeout,
    connectionTimeout: http.request_timeout,
    keepAliveTimeout: 5_000,
    maxRequestsPerSocket: 1_000,
    return503OnClosing: true,
    // Erreurs produites avant les hooks (URL mal encodée...) : format commun, sans refléter l'entrée.
    frameworkErrors: (_error, request, reply) => {
      applyBaselineHeaders(request, reply, hsts);
      return sendError(reply, request, 400);
    },
  });
  app.server.maxConnections = MAX_CONNECTIONS;
  app.server.headersTimeout = HEADERS_TIMEOUT_MS;
  const connections = new ConnectionLimiter({
    maxPerClient: MAX_CONNECTIONS_PER_CLIENT,
    trustedProxies: http.trusted_proxies,
    logger: deps.logger,
  });
  connections.watch(app.server);
  return app;
}

/** Délai court sur chaque corps ; enregistré après l'autorisation, le crochet ne voit que les requêtes admises. */
function registerBodyDeadlines(app: FastifyInstance, deps: Deps): void {
  const deadlines = new BodyDeadlines(deps.logger);
  deadlines.watch(app.server);
  app.addHook('onRequest', async (request, reply) => {
    if (request.routeOptions.config.longBody === true) deadlines.lift(request.raw, reply.raw);
  });
}

function registerProbes(app: FastifyInstance, checks: ReadonlyArray<() => boolean>): void {
  app.get('/healthz', { config: { public: true } }, async (_request, reply) => reply.type('text/plain').send('ok'));
  app.get('/readyz', { config: { public: true } }, async (request, reply) => {
    const ready = checks.every((check) => {
      try {
        return check();
      } catch (error) {
        request.log.warn({ event: 'http.readiness_check_failed', err: error }, 'readiness check failed');
        return false;
      }
    });
    return reply
      .code(ready ? 200 : 503)
      .type('text/plain')
      .send(ready ? 'ready' : 'not ready');
  });
}

export async function buildServer(deps: Deps, options: ServerOptions = {}): Promise<FastifyInstance> {
  // HSTS dès que l'application est publiée en https (TLS intégré, ACME ou reverse proxy).
  const hsts = new URL(deps.config.server.public_url).protocol === 'https:';
  const app = createFastify(deps, hsts);

  // Doit précéder tout enregistrement de route : une route non déclarée bloque le démarrage.
  app.addHook('onRoute', (route) => {
    assertRouteDeclared(route);
    assertRepositoryScope(route);
  });
  await app.register(helmet, {
    contentSecurityPolicy: { useDefaults: false, directives: CSP_DIRECTIVES },
    referrerPolicy: { policy: 'no-referrer' },
    crossOriginOpenerPolicy: { policy: 'same-origin' },
    crossOriginResourcePolicy: { policy: 'same-origin' },
    hsts: hsts ? { maxAge: 31_536_000, includeSubDomains: true } : false,
  });
  registerCsrfProtection(app, new URL(deps.config.server.public_url).origin);
  registerAuthorization(app, { api: options.access, web: options.webAccess });
  registerBodyDeadlines(app, deps);
  app.addHook('onSend', async (request, reply) => applyCommonHeaders(request, reply));
  registerErrorHandlers(app);
  registerProbes(app, options.readinessChecks ?? []);

  await options.register?.(app);
  await app.ready();
  return app;
}
