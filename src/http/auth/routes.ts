import rateLimit from '@fastify/rate-limit';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { expiredCookie, LOGIN_CSRF_COOKIE, readTokenCookie, SESSION_COOKIE, tokenCookie } from '#auth/cookies.js';
import type { LoginOutcome } from '#auth/local-login.types.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { LockmasterError } from '#domain/errors.js';
import type { InternalPath } from '#domain/internal-path.types.js';
import { clientOf, recordedAddress } from '#net/client-address.js';
import { abortOnDisconnect } from '../disconnect.js';
import { sendError } from '../errors.js';
import { registerFormParser } from '../form-parser.js';
import { KeyedSlots } from '../keyed-slots.js';
import { nextPath, secondFactorPath } from './next-path.js';
import type { AuthRouteServices, LoginView } from './types.js';

// Connexion locale et déconnexion (docs/06, « Hors /api/v1 »). Le jeton CSRF est contrôlé par les crochets
// globaux de src/http/csrf.ts, avant ces gestionnaires.

const LOGIN = '/login';
const RATE_WINDOW_MS = 60_000;
/** Une vérification scrypt dure moins d'une seconde : la file se vide en quelques secondes. */
const BUSY_RETRY_SECONDS = 5;
/**
 * Porte les champs les plus longs admis ci-dessous, soit 17 739 octets : un caractère de trois octets UTF-8 en
 * occupe neuf une fois encodé (`%E6%BC%A2`), pour 256 + 1024 caractères, plus `next` (2048 caractères ASCII de
 * trois octets) et `_csrf`. Le coût de l'analyse est borné par le nombre de champs (src/http/form-parser.ts).
 */
const MAX_BODY_BYTES = 20 * 1024;
/** Part d'un client dans la file scrypt, commune à tous (SEC-22) : sans elle, quatre clients la remplissent. */
const MAX_PENDING_LOGINS_PER_CLIENT = 3;
/** File pleine, ou client parti avant son tour (personne ne lit alors la réponse). */
const UNVERIFIED_CODES: ReadonlySet<string> = new Set(['PASSWORD_HASHER_BUSY', 'PASSWORD_ABORTED']);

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
 * Client compté par la limite de débit et la part de file. Derrière un proxy absent de `http.trusted_proxies`,
 * tous partagent l'adresse du proxy, donc un seul compteur : ces limites gênent alors tout le monde, mais ne se
 * relâchent jamais.
 */
function clientKey(request: FastifyRequest): string {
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

/** Refus sans vérification : trop d'essais en cours (429 pour ce client, 503 pour tous). */
function sendTooBusy(request: FastifyRequest, reply: FastifyReply, status: 429 | 503) {
  reply.header('retry-after', BUSY_RETRY_SECONDS);
  return sendError(reply, request, status);
}

function registerLogin(scope: FastifyInstance, services: AuthRouteServices): void {
  const { login, renderLogin, loginRatePerMinute } = services;
  const config = { public: true, rateLimit: { max: loginRatePerMinute, timeWindow: RATE_WINDOW_MS } } as const;
  const slots = new KeyedSlots(MAX_PENDING_LOGINS_PER_CLIENT);

  scope.post(LOGIN, { config, bodyLimit: MAX_BODY_BYTES }, async (request, reply) => {
    const form = loginForm.safeParse(request.body);
    if (!form.success) return sendError(reply, request, 400);
    const client = clientKey(request);
    if (!slots.acquire(client)) return sendTooBusy(request, reply, 429);
    let outcome: LoginOutcome;
    try {
      outcome = await login.login({
        ...form.data,
        ip: request.ip,
        userAgent: request.headers['user-agent'] ?? null,
        cookieHeader: request.headers.cookie,
        signal: abortOnDisconnect(reply),
      });
    } catch (error) {
      const isUnverified = error instanceof LockmasterError && UNVERIFIED_CODES.has(error.code);
      if (!isUnverified) throw error;
      return sendTooBusy(request, reply, 503);
    } finally {
      slots.release(client);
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
  scope.post('/logout', { config: { mfaPending: true }, bodyLimit: MAX_BODY_BYTES }, async (request, reply) => {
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
    await scope.register(rateLimit, { global: false, keyGenerator: clientKey });
    registerLogin(scope, services);
    registerLogout(scope, services);
  });
}
