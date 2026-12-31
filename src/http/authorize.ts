import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ApiAccess } from '#auth/api-access.types.js';
import type { ApiPrincipal } from '#auth/api-tokens.types.js';
import { sendError } from './errors.js';

// Autorisation appliquée à CHAQUE requête (invariant 7) : seule une route déclarée
// `config.public: true` répond sans identifiants. Sous /api/v1, seul le jeton Bearer compte (les cookies
// sont ignorés, docs/06 §1) ; le jeton, le compte et ses rôles sont relus en base à chaque requête.
// Les autres routes (interface web) restent refusées jusqu'aux sessions de M6. Les requêtes sans route
// (404) passent : elles aboutissent au seul gestionnaire 404 du serveur.

declare module 'fastify' {
  interface FastifyRequest {
    /** Appelant authentifié, posé par le contrôle d'accès ; null sur une route publique. */
    principal: ApiPrincipal | null;
  }
}

const API_PREFIX = '/api/v1/';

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

export function registerAuthorization(app: FastifyInstance, access: ApiAccess | undefined): void {
  app.decorateRequest('principal', null);
  app.addHook('onRequest', async (request, reply) => {
    const config = request.routeOptions.config;
    if (request.is404 || config.public === true) return;
    const isApiRoute = request.routeOptions.url?.startsWith(API_PREFIX) === true;
    if (access === undefined || !isApiRoute) return sendError(reply, request, 401);

    const principal = access.authenticate(request.headers.authorization);
    if (principal === null) return sendError(reply, request, 401);
    if (!isAllowed(access, principal, request)) return sendError(reply, request, 403);
    request.principal = principal;
  });
}

function isAllowed(access: ApiAccess, principal: ApiPrincipal, request: FastifyRequest): boolean {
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
