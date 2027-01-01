import type { FastifyInstance, InjectOptions } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { ApiAccess } from '#auth/api-access.types.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { registerFormParser } from '#http/form-parser.js';
import { buildServer } from '#http/server.js';
import { FakeWebAccess } from '#test/fakes/web-access.js';
import { testDeps } from '#test/helpers/deps.js';

// Contrôle CSRF de l'interface web (ADR-0004, docs/07) : global, donc actif sur une route qui n'en dit rien ;
// exigé de toute écriture hors /api/v1, connexion comprise. L'API ignore les cookies et n'y est pas soumise.

const COOKIE = 'session=alice';
const OTHER_COOKIE = 'session=bob';
const PUBLIC_ORIGIN = 'https://lockmaster.example.com';
const BEARER = 'Bearer jeton-de-test';

const apiAccess: ApiAccess = {
  authenticate: (authorization) =>
    authorization === BEARER ? { kind: 'token', tokenId: 't', userId: 'ci', scopes: [] } : null,
  allows: () => true,
  allowsSomewhere: () => true,
};

let app: FastifyInstance;
let webAccess: FakeWebAccess;
let handled: string[];

beforeEach(async () => {
  handled = [];
  webAccess = new FakeWebAccess();
  webAccess.signIn(COOKIE, [{ permission: 'settings:manage', repo: null }]);
  webAccess.signIn(OTHER_COOKIE, [{ permission: 'settings:manage', repo: null }]);
  app = await buildServer(testDeps(), {
    access: apiAccess,
    webAccess,
    register: (instance) => {
      registerFormParser(instance);
      const url = '/reglages';
      // Aucune de ces routes ne mentionne le contrôle CSRF : il s'applique sans qu'elles le demandent.
      const config = { perm: 'settings:manage' } as const;
      const handler = async (request: { method: string }) => {
        handled.push(request.method);
        return 'ok';
      };
      instance.route({ method: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], url, config, handler });
      instance.post('/publique', { config: { public: true } }, handler);
      instance.post('/api/v1/reglages', { config }, handler);
    },
  });
});
afterEach(() => app.close());

function csrfOf(cookie: string): string {
  const principal = webAccess.authenticate(cookie);
  if (principal === null) throw new Error('session inconnue');
  return principal.csrfToken;
}

const form = (fields: Record<string, string>) => new URLSearchParams(fields).toString();
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' };

async function send(options: InjectOptions) {
  const response = await app.inject(options);
  return { status: response.statusCode, body: response.body };
}

describe('écriture sous session', () => {
  it.each(['POST', 'PUT', 'PATCH', 'DELETE'] as const)('%s sans jeton : 403, route jamais exécutée', async (method) => {
    const { status, body } = await send({ method, url: '/reglages', headers: { cookie: COOKIE } });
    expect(status).toBe(403);
    expect(body).toContain('CSRF_INVALID');
    expect(handled).toEqual([]);
  });

  it('accepte le jeton de la session, en en-tête ou en champ de formulaire', async () => {
    const withHeader = { cookie: COOKIE, 'x-csrf-token': csrfOf(COOKIE) };
    expect((await send({ method: 'DELETE', url: '/reglages', headers: withHeader })).status).toBe(200);
    const headers = { cookie: COOKIE, ...FORM_TYPE };
    const payload = form({ _csrf: csrfOf(COOKIE) });
    expect((await send({ method: 'POST', url: '/reglages', headers, payload })).status).toBe(200);
  });

  it.each([
    ['vide', () => ''],
    ["d'une autre session", () => csrfOf(OTHER_COOKIE)],
    ['tronqué', () => csrfOf(COOKIE).slice(0, -1)],
  ])('refuse un jeton %s', async (_label, token) => {
    const headers = { cookie: COOKIE, 'x-csrf-token': token() };
    expect((await send({ method: 'POST', url: '/reglages', headers })).status).toBe(403);
  });

  it('refuse un champ répété, et ne lit pas le jeton dans la chaîne de requête', async () => {
    const token = encodeURIComponent(csrfOf(COOKIE));
    const headers = { cookie: COOKIE, ...FORM_TYPE };
    const payload = `_csrf=${token}&_csrf=${token}`;
    expect((await send({ method: 'POST', url: '/reglages', headers, payload })).status).toBe(403);
    expect((await send({ method: 'POST', url: `/reglages?_csrf=${token}`, headers })).status).toBe(403);
  });

  it("une lecture n'exige pas de jeton", async () => {
    expect((await send({ method: 'GET', url: '/reglages', headers: { cookie: COOKIE } })).status).toBe(200);
  });
});

describe('écriture publique (connexion) : jeton lié au navigateur par un cookie', () => {
  const { token } = generateSecretToken();
  const other = generateSecretToken().token;
  const post = (cookie: string | undefined, submitted: string | undefined) => {
    const headers: Record<string, string> = { ...FORM_TYPE };
    if (cookie !== undefined) headers['cookie'] = `__Host-lockmaster_login=${cookie}`;
    const payload = submitted === undefined ? 'x=1' : form({ _csrf: submitted });
    return send({ method: 'POST', url: '/publique', headers, payload });
  };

  it('accepte le jeton du cookie, et lui seul', async () => {
    expect((await post(token, token)).status).toBe(200);
    expect((await post(token, other)).status).toBe(403);
    expect((await post(token, undefined)).status).toBe(403);
    expect((await post(undefined, token)).status).toBe(403);
    expect((await post('', '')).status).toBe(403);
  });
});

describe('provenance de la requête', () => {
  const postFrom = (extra: Record<string, string>) =>
    send({ method: 'POST', url: '/reglages', headers: { cookie: COOKIE, 'x-csrf-token': csrfOf(COOKIE), ...extra } });

  it.each([
    ['même origine', { 'sec-fetch-site': 'same-origin', origin: PUBLIC_ORIGIN }, 200],
    // Referrer-Policy: no-referrer fait envoyer « Origin: null » par un formulaire de même origine.
    ['formulaire de même origine', { 'sec-fetch-site': 'same-origin', origin: 'null' }, 200],
    [
      'autre nom du même serveur, garanti par le navigateur',
      { 'sec-fetch-site': 'same-origin', origin: 'https://autre' },
      200,
    ],
    ['autre site', { 'sec-fetch-site': 'cross-site', origin: 'null' }, 403],
    ['autre sous-domaine', { 'sec-fetch-site': 'same-site', origin: PUBLIC_ORIGIN }, 403],
    ['valeur inconnue', { 'sec-fetch-site': 'inconnu' }, 403],
    ['ancien navigateur, même origine', { origin: PUBLIC_ORIGIN }, 200],
    ['ancien navigateur, autre origine', { origin: 'https://evil.example' }, 403],
    ['ancien navigateur, autre port', { origin: `${PUBLIC_ORIGIN}:8443` }, 403],
  ])('%s', async (_label, headers, status) => {
    expect((await postFrom(headers)).status).toBe(status);
  });
});

describe('/api/v1', () => {
  it('ignore le cookie et n exige pas de jeton CSRF du porteur', async () => {
    const url = '/api/v1/reglages';
    expect((await send({ method: 'POST', url, headers: { authorization: BEARER } })).status).toBe(200);
    const headers = { cookie: COOKIE, 'x-csrf-token': csrfOf(COOKIE) };
    expect((await send({ method: 'POST', url, headers })).status).toBe(401);
  });
});

describe('formulaires', () => {
  it('sont bornés à 64 Kio (413)', async () => {
    const headers = { cookie: COOKIE, ...FORM_TYPE };
    const payload = form({ _csrf: csrfOf(COOKIE), x: 'a'.repeat(64 * 1024) });
    expect((await send({ method: 'POST', url: '/reglages', headers, payload })).status).toBe(413);
  });
});
