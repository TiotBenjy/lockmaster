import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { expiredCookie, LOGIN_CSRF_COOKIE, readTokenCookie, SESSION_COOKIE, tokenCookie } from '#auth/cookies.js';
import type { LoginOutcome } from '#auth/local-login.types.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { LockmasterError } from '#domain/errors.js';
import type { InternalPath } from '#domain/internal-path.types.js';
import { clientOf, recordedAddress } from '#net/client-address.js';
import { sendError } from '../errors.js';
import { registerFormParser } from '../form-parser.js';
import { nextPath, secondFactorPath } from './next-path.js';
import type { AuthRouteServices, LoginView } from './types.js';

// Connexion locale et déconnexion (docs/06, « Hors /api/v1 »). Le jeton CSRF est contrôlé par les crochets
// globaux de src/http/csrf.ts, avant ces gestionnaires.

const LOGIN = '/login';
const RATE_WINDOW_MS = 60_000;
/** Une vérification scrypt dure moins d'une seconde : la file se vide en quelques secondes. */
const BUSY_RETRY_SECONDS = 5;

const loginForm = z.object({
  username: z.string().min(1).max(256),
  password: z.string().min(1).max(1024),
});
/** À part du formulaire : un `next` invalide ne fait pas refuser la connexion. */
const nextField = z.object({ next: z.unknown() });

function requestedPage(source: unknown): InternalPath {
  return nextPath(nextField.safeParse(source).data?.next);
}

/**
 * Client compté par la limite de débit. Derrière un proxy absent de `http.trusted_proxies`, tous partagent
 * l'adresse du proxy, donc un seul compteur : la limite gêne alors tout le monde, mais ne se relâche jamais.
 */
function rateLimitKey(request: FastifyRequest): string {
  const address = recordedAddress(request.ip);
  return address === null ? 'unknown' : clientOf(address);
}

function sendLoginPage(reply: FastifyReply, render: (view: LoginView) => string, view: LoginView) {
  return reply.type('text/html; charset=utf-8').send(render(view));
}

/** Jeton du formulaire : celui du navigateur s'il en a un, pour que deux onglets restent utilisables. */
function loginCsrfToken(request: FastifyRequest, reply: FastifyReply): string {
  const current = readTokenCookie(request.headers.cookie, LOGIN_CSRF_COOKIE);
  if (current !== undefined) return current;
  const { token } = generateSecretToken();
  reply.header('set-cookie', tokenCookie(LOGIN_CSRF_COOKIE, token));
  return token;
}

function registerLogin(scope: FastifyInstance, services: AuthRouteServices): void {
  const { login, renderLogin, loginRatePerMinute } = services;
  const config = { public: true, rateLimit: { max: loginRatePerMinute, timeWindow: RATE_WINDOW_MS } } as const;

  scope.post(LOGIN, { config }, async (request, reply) => {
    const form = loginForm.safeParse(request.body);
    if (!form.success) return sendError(reply, request, 400);
    let outcome: LoginOutcome;
    try {
      outcome = await login.login({
        ...form.data,
        ip: request.ip,
        userAgent: request.headers['user-agent'] ?? null,
        cookieHeader: request.headers.cookie,
      });
    } catch (error) {
      const isBusy = error instanceof LockmasterError && error.code === 'PASSWORD_HASHER_BUSY';
      if (!isBusy) throw error;
      reply.header('retry-after', BUSY_RETRY_SECONDS);
      return sendError(reply, request, 503);
    }
    if (!outcome.accepted) return sendRefusal(request, reply, renderLogin);
    reply.header('set-cookie', [tokenCookie(SESSION_COOKIE, outcome.sessionToken), expiredCookie(LOGIN_CSRF_COOKIE)]);
    const next = requestedPage(request.body);
    return reply.redirect(outcome.mfaPending ? secondFactorPath(next) : next, 303);
  });

  if (renderLogin === undefined) return;
  scope.get(LOGIN, { config: { public: true } }, async (request, reply) => {
    const view = { csrfToken: loginCsrfToken(request, reply), hasFailed: false, next: requestedPage(request.query) };
    return sendLoginPage(reply, renderLogin, view);
  });
}

/** Même réponse pour tout refus : le motif n'est que dans l'audit. */
function sendRefusal(request: FastifyRequest, reply: FastifyReply, renderLogin: AuthRouteServices['renderLogin']) {
  if (renderLogin === undefined) return sendError(reply, request, 401, 'LOGIN_FAILED');
  const view = { csrfToken: loginCsrfToken(request, reply), hasFailed: true, next: requestedPage(request.body) };
  return sendLoginPage(reply.code(401), renderLogin, view);
}

function registerLogout(scope: FastifyInstance, services: AuthRouteServices): void {
  scope.post('/logout', { config: { mfaPending: true } }, async (request, reply) => {
    const { webPrincipal } = request;
    if (webPrincipal === null) return sendError(reply, request, 401);
    services.sessions.logout({ id: webPrincipal.sessionId, userId: webPrincipal.userId }, request.ip);
    reply.header('set-cookie', expiredCookie(SESSION_COOKIE));
    return reply.redirect(LOGIN, 303);
  });
}

/** Contexte encapsulé : les formulaires et la limite de débit ne concernent que ces routes. */
export async function registerAuthRoutes(app: FastifyInstance, services: AuthRouteServices): Promise<void> {
  await app.register(async (scope) => {
    registerFormParser(scope);
    await scope.register(rateLimit, { global: false, keyGenerator: rateLimitKey });
    registerLogin(scope, services);
    registerLogout(scope, services);
  });
}
