import type { IncomingHttpHeaders } from 'node:http';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { LOGIN_CSRF_COOKIE, readTokenCookie } from '#auth/cookies.js';
import { tokensEqual } from '#crypto/tokens.js';
import { isApiRoute } from './authorize.js';
import { sendError } from './errors.js';

// Protection CSRF de l'interface web (ADR-0004) : deux crochets globaux, qui s'appliquent à toute écriture hors
// /api/v1 sans que la route ait à le demander ni puisse s'en dispenser. Écrite ici plutôt que par
// @fastify/csrf-protection, dont le contrôle se branche route par route, donc peut s'oublier.
//  1. Provenance (avant toute lecture en base) : une requête d'un autre site est refusée.
//  2. Jeton, champ `_csrf` ou en-tête `X-CSRF-Token`, comparé en temps constant à celui de la session ; sur une
//     route publique (connexion, sans session), à celui du cookie `__Host-` posé avec le formulaire, qu'un
//     autre site ne peut ni lire ni imposer.
// Un corps lu en flux (envoi de fichier) n'est pas encore analysé ici : le jeton y passe par l'en-tête.

const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);
/** `none` : requête née de l'utilisateur lui-même, jamais d'une page. */
const TRUSTED_FETCH_SITES: ReadonlySet<string> = new Set(['same-origin', 'none']);

function isProtected(request: FastifyRequest): boolean {
  return !request.is404 && !SAFE_METHODS.has(request.method) && !isApiRoute(request);
}

/**
 * Sec-Fetch-Site fait foi : il est écrit par le navigateur, hors de portée des pages. Sans lui (ancien
 * navigateur), l'origine doit être celle de `server.public_url`. « Origin: null » ne prouve rien : notre
 * Referrer-Policy (no-referrer) le fait envoyer par nos propres formulaires ; le jeton tranche alors.
 */
function comesFromAnotherSite(headers: IncomingHttpHeaders, publicOrigin: string): boolean {
  const fetchSite = headers['sec-fetch-site'];
  if (fetchSite !== undefined) return typeof fetchSite !== 'string' || !TRUSTED_FETCH_SITES.has(fetchSite);
  const { origin } = headers;
  if (origin === undefined || origin === 'null') return false;
  return origin !== publicOrigin;
}

function submittedToken(request: FastifyRequest): string | undefined {
  const header = request.headers['x-csrf-token'];
  if (header !== undefined) return typeof header === 'string' ? header : undefined;
  const { body } = request;
  if (typeof body !== 'object' || body === null || !('_csrf' in body)) return undefined;
  return typeof body._csrf === 'string' ? body._csrf : undefined;
}

function expectedToken(request: FastifyRequest): string | undefined {
  const isPublicRoute = request.routeOptions.config.public === true;
  if (isPublicRoute) return readTokenCookie(request.headers.cookie, LOGIN_CSRF_COOKIE);
  return request.webPrincipal?.csrfToken;
}

function hasValidToken(request: FastifyRequest): boolean {
  const expected = expectedToken(request);
  const submitted = submittedToken(request);
  if (expected === undefined || submitted === undefined) return false;
  return tokensEqual(submitted, expected);
}

export function registerCsrfProtection(app: FastifyInstance, publicOrigin: string): void {
  app.addHook('onRequest', async (request, reply) => {
    if (!isProtected(request) || !comesFromAnotherSite(request.headers, publicOrigin)) return;
    request.log.warn({ event: 'http.cross_site_rejected', ip: request.ip }, 'cross-site request rejected');
    return sendError(reply, request, 403, 'CROSS_SITE');
  });
  app.addHook('preValidation', async (request, reply) => {
    if (!isProtected(request) || hasValidToken(request)) return;
    request.log.warn({ event: 'http.csrf_rejected', ip: request.ip }, 'missing or invalid CSRF token');
    return sendError(reply, request, 403, 'CSRF_INVALID');
  });
}
