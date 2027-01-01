import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ApiAccess, PermissionCheck } from '#auth/api-access.types.js';
import type { ApiPrincipal } from '#auth/api-tokens.types.js';
import type { WebAccess, WebPrincipal } from '#auth/web-access.types.js';
import { sendError } from './errors.js';

// Autorisation appliquée à CHAQUE requête (invariant 7) : seule une route déclarée
// `config.public: true` répond sans identifiants. Sous /api/v1, seul le jeton Bearer compte (les cookies
// sont ignorés, docs/06 §1) ; le jeton, le compte et ses rôles sont relus en base à chaque requête.
// Les autres routes (interface web) passent par leur propre contrôle d'accès, qui ne voit que les cookies
// (le Bearer y est ignoré) ; une session dont le second facteur est attendu n'atteint que les routes déclarées
// `mfaPending` (SEC-10). Un contrôle non fourni refuse tout. Les requêtes sans route (404) passent :
// elles aboutissent au seul gestionnaire 404 du serveur.

declare module 'fastify' {
  interface FastifyRequest {
    /** Appelant de l'API authentifié par son jeton ; null sur une route publique ou de l'interface web. */
    principal: ApiPrincipal | null;
    /** Appelant de l'interface web authentifié par sa session ; null sur une route publique ou de l'API. */
    webPrincipal: WebPrincipal | null;
  }
}

/** Contrôles d'accès injectés, un par famille de routes ; absent, la famille est refusée en 401. */
interface AccessControls {
  api: ApiAccess | undefined;
  web: WebAccess | undefined;
}

const API_PREFIX = '/api/v1/';

/** Vrai pour une route de l'API, d'après l'URL déclarée de la route et non celle de la requête. */
export function isApiRoute(request: FastifyRequest): boolean {
  return request.routeOptions.url?.startsWith(API_PREFIX) === true;
}

/**
 * Nom de dépôt visé par la route : paramètre de l'URL (`repoParam`) ou dépôt de la ressource (`repoOf`) ;
 * null pour une permission globale, undefined pour une ressource inconnue.
 */
function targetRepository(request: FastifyRequest): string | null | undefined {
  const { repoParam, repoOf } = request.routeOptions.config;
  if (repoOf !== undefined) return repoOf(request.params);
  if (repoParam === undefined) return null;
  const value = (request.params as Record<string, unknown> | undefined)?.[repoParam];
  if (typeof value !== 'string') return undefined;
  return value;
}

export function registerAuthorization(app: FastifyInstance, controls: AccessControls): void {
  app.decorateRequest('principal', null);
  app.decorateRequest('webPrincipal', null);
  app.addHook('onRequest', async (request, reply) => {
    if (request.is404 || request.routeOptions.config.public === true) return;
    if (isApiRoute(request)) return authorizeApi(controls.api, request, reply);
    return authorizeWeb(controls.web, request, reply);
  });
}

async function authorizeApi(access: ApiAccess | undefined, request: FastifyRequest, reply: FastifyReply) {
  const principal = access?.authenticate(request.headers.authorization) ?? null;
  if (access === undefined || principal === null) return sendError(reply, request, 401);
  if (!isAllowed(access, principal, request)) return sendError(reply, request, 403);
  request.principal = principal;
}

async function authorizeWeb(access: WebAccess | undefined, request: FastifyRequest, reply: FastifyReply) {
  const principal = access?.authenticate(request.headers.cookie) ?? null;
  if (access === undefined || principal === null) return sendError(reply, request, 401);
  const { mfaPending: isOpenWhilePending, anySession } = request.routeOptions.config;
  if (isOpenWhilePending !== true) {
    if (principal.mfaPending) return sendError(reply, request, 403, 'MFA_REQUIRED');
    if (anySession !== true && !isAllowed(access, principal, request)) return sendError(reply, request, 403);
  }
  request.webPrincipal = principal;
}

function isAllowed<Principal>(
  access: PermissionCheck<Principal>,
  principal: Principal,
  request: FastifyRequest,
): boolean {
  const config = request.routeOptions.config;
  // Toujours défini : le hook onRoute refuse une route sans permission ni `public`.
  const permission = config.perm;
  if (permission === undefined) return false;
  if (config.readAlternative === true && access.allows(principal, 'system:read', null)) return true;
  // Liste filtrée : la route ne rend ensuite que les dépôts permis (filtre du service). Portée lue dans le
  // corps : le service revérifie sur le dépôt du corps (route-guard.ts).
  if (config.anyRepo === true || config.scopeFromBody === true) return access.allowsSomewhere(principal, permission);
  const repoName = targetRepository(request);
  if (repoName === undefined) return false;
  return access.allows(principal, permission, repoName);
}
