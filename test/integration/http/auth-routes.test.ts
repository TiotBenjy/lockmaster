import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { LoginService } from '#auth/local-login.types.js';
import { createSessionService } from '#auth/session-service.js';
import { createWebAccess } from '#auth/web-access.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { LockmasterError } from '#domain/errors.js';
import { registerAuthRoutes } from '#http/auth/routes.js';
import type { LoginView } from '#http/auth/types.js';
import { buildServer } from '#http/server.js';
import { SESSION_POLICY, type TestAccount } from '#test/helpers/auth-bench.js';
import { testDeps } from '#test/helpers/deps.js';
import { LoginBench } from '#test/helpers/login-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// POST /login et POST /logout (docs/06, « Hors /api/v1 ») : formulaires, cookies, redirections, limite de débit.

const RATE = 4;
const CSRF = generateSecretToken().token;
const LOGIN_COOKIE = `__Host-lockmaster_login=${CSRF}`;
const ATTRIBUTES = 'Path=/; Secure; HttpOnly; SameSite=Strict';
const COOKIE_CLEARED = `${ATTRIBUTES}; Max-Age=0`;

let bench: LoginBench;
let app: FastifyInstance;
let alice: TestAccount;

interface ServerPatch {
  login?: LoginService;
  renderLogin?: (view: LoginView) => string;
}

async function server(patch: ServerPatch = {}): Promise<FastifyInstance> {
  const { db, clock, recorder } = bench;
  const services = {
    login: patch.login ?? bench.localLogin(),
    sessions: createSessionService({ db, clock, recorder }),
    loginRatePerMinute: RATE,
  };
  return buildServer(testDeps(), {
    webAccess: createWebAccess({ db, clock, sessions: SESSION_POLICY, mfaRequiredRoles: ['admin'] }),
    register: (instance) =>
      registerAuthRoutes(
        instance,
        patch.renderLogin === undefined ? services : { ...services, renderLogin: patch.renderLogin },
      ),
  });
}

beforeEach(async () => {
  bench = new LoginBench('auth-routes');
  alice = await bench.addAccount('alice');
  app = await server();
});
afterEach(async () => {
  await app.close();
  bench.close();
});

interface PostOptions {
  fields?: Record<string, string>;
  cookie?: string;
  remoteAddress?: string;
}

function post(url: string, { fields = {}, cookie = LOGIN_COOKIE, remoteAddress = '192.0.2.10' }: PostOptions = {}) {
  const headers = { 'content-type': 'application/x-www-form-urlencoded', cookie };
  const payload = new URLSearchParams({ _csrf: CSRF, ...fields }).toString();
  return app.inject({ method: 'POST', url, headers, payload, remoteAddress });
}
const credentials = (account: TestAccount) => ({ username: account.username, password: account.password });
const setCookies = (response: Awaited<ReturnType<typeof post>>) => [response.headers['set-cookie'] ?? []].flat();

describe('POST /login', () => {
  it('ouvre la session : 303 vers l accueil, cookie __Host- posé, cookie de connexion effacé', async () => {
    const response = await post('/login', { fields: credentials(alice) });
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe('/');
    expect(response.headers['cache-control']).toBe('no-store');
    const [session, login] = setCookies(response);
    expect(session).toMatch(/^__Host-lockmaster_session=[A-Za-z0-9_-]{43}; /);
    expect(session?.split('; ').slice(1).join('; ')).toBe(ATTRIBUTES);
    expect(login).toBe(`__Host-lockmaster_login=; ${COOKIE_CLEARED}`);
    expect(bench.audit().at(-1)).toMatchObject({ action: 'login.success', ip: '192.0.2.10' });
  });

  it('envoie vers le second facteur quand il est exigé', async () => {
    bench.grant(alice.id, 'admin');
    expect((await post('/login', { fields: credentials(alice) })).headers.location).toBe('/login/mfa');
  });

  it.each([
    ['/reviews?page=2', '/reviews?page=2', '/login/mfa?next=%2Freviews%3Fpage%3D2'],
    ['//evil.example', '/', '/login/mfa'],
    ['/logout', '/', '/login/mfa'],
  ])('next=%s : mène à %s, ou le garde pour le second facteur', async (next, direct, throughMfa) => {
    const fields = { ...credentials(alice), next };
    expect((await post('/login', { fields })).headers.location).toBe(direct);
    bench.grant(alice.id, 'admin');
    expect((await post('/login', { fields })).headers.location).toBe(throughMfa);
  });

  it('répond exactement de même à un compte inconnu et à un mauvais mot de passe', async () => {
    const replies = [
      await post('/login', { fields: { username: 'alice', password: testPassword() } }),
      await post('/login', { fields: { username: 'personne', password: testPassword() } }),
    ];
    for (const reply of replies) {
      expect(reply.statusCode).toBe(401);
      expect(reply.json()).toMatchObject({ error: { code: 'LOGIN_FAILED', message: 'authentification requise' } });
      expect(setCookies(reply)).toEqual([]);
    }
    const headerNames = replies.map((reply) => Object.keys(reply.headers).sort());
    expect(headerNames[0]).toEqual(headerNames[1]);
  });

  it.each([
    ['identifiant absent', { password: 'x' }],
    ['mot de passe vide', { username: 'alice', password: '' }],
    ['identifiant trop long', { username: 'a'.repeat(257), password: 'x' }],
    ['mot de passe trop long', { username: 'alice', password: 'x'.repeat(1025) }],
  ])('%s : 400, aucune vérification', async (_label, fields) => {
    expect((await post('/login', { fields })).statusCode).toBe(400);
    expect(bench.derivations).toBe(0);
  });

  it.each(['/login', '/logout'])('%s refuse un corps de plus de 20 Kio (413)', async (url) => {
    const { cookie } = bench.openSession(alice.id);
    const reply = (length: number) => post(url, { cookie, fields: { x: 'a'.repeat(length) } });
    expect((await reply(20 * 1024)).statusCode).toBe(413);
    expect((await reply(19 * 1024)).statusCode).toBe(403);
  });

  it('accepte les champs les plus longs du schéma, une fois encodés', async () => {
    // Trois octets UTF-8, donc neuf caractères une fois encodé : le pire cas par caractère.
    const ideograph = '\u6f22';
    const long = { username: 'alice', password: ideograph.repeat(1024) };
    expect((await post('/login', { fields: long })).statusCode).toBe(401);
    const longest = { ...long, username: ideograph.repeat(256), next: `/${'%'.repeat(2047)}` };
    expect((await post('/login', { fields: longest })).statusCode).toBe(401);
    expect(bench.derivations).toBe(2);
  });

  it('sans jeton CSRF : 403, aucune vérification (CSRF de connexion)', async () => {
    expect((await post('/login', { fields: credentials(alice), cookie: '' })).statusCode).toBe(403);
    expect(bench.derivations).toBe(0);
  });

  it('file de vérifications pleine : 503 immédiat avec Retry-After', async () => {
    await app.close();
    const login = async () => {
      throw new LockmasterError('PASSWORD_HASHER_BUSY', 'file pleine');
    };
    app = await server({ login: { login } });
    const response = await post('/login', { fields: credentials(alice) });
    expect(response.statusCode).toBe(503);
    expect(response.headers['retry-after']).toBe('5');
  });
});

describe('limite de débit de /login', () => {
  const attempt = (remoteAddress: string) =>
    post('/login', { fields: { username: 'x', password: 'x' }, remoteAddress });

  it('refuse en 429 au-delà du seuil, par client', async () => {
    for (let count = 0; count < RATE; count++) expect((await attempt('192.0.2.1')).statusCode).toBe(401);
    const refused = await attempt('192.0.2.1');
    expect(refused.statusCode).toBe(429);
    expect(refused.json()).toMatchObject({ error: { code: 'RATE_LIMITED' } });
    expect(refused.headers['retry-after']).toBeDefined();
    expect(bench.derivations).toBe(RATE);
    expect((await attempt('192.0.2.2')).statusCode).toBe(401);
  });

  it("compte ensemble les adresses d'un même /64 IPv6", async () => {
    for (let count = 0; count < RATE; count++) await attempt(`2001:db8::${count + 1}`);
    expect((await attempt('2001:db8::ffff')).statusCode).toBe(429);
    expect((await attempt('2001:db8:0:1::1')).statusCode).toBe(401);
  });
});

describe('GET /login : couture du rendu', () => {
  const view = (response: { body: string }) => JSON.parse(response.body) as LoginView;
  beforeEach(async () => {
    await app.close();
    app = await server({ renderLogin: (shown) => JSON.stringify(shown) });
  });

  it('pose un jeton CSRF, que le formulaire renvoie', async () => {
    const page = await app.inject({ method: 'GET', url: '/login' });
    expect(page.headers['content-type']).toBe('text/html; charset=utf-8');
    const { csrfToken, hasFailed } = view(page);
    expect(hasFailed).toBe(false);
    expect(page.headers['set-cookie']).toBe(`__Host-lockmaster_login=${csrfToken}; ${ATTRIBUTES}`);
    const cookie = `__Host-lockmaster_login=${csrfToken}`;
    const response = await post('/login', { fields: { ...credentials(alice), _csrf: csrfToken }, cookie });
    expect(response.statusCode).toBe(303);
  });

  it('garde le jeton déjà posé : deux onglets restent utilisables', async () => {
    const page = await app.inject({ method: 'GET', url: '/login', headers: { cookie: LOGIN_COOKIE } });
    expect(view(page).csrfToken).toBe(CSRF);
  });

  it('rend le formulaire en 401 après un échec, sans motif ni identifiant', async () => {
    const response = await post('/login', { fields: { username: 'alice', password: testPassword() } });
    expect(response.statusCode).toBe(401);
    expect(view(response)).toEqual({ csrfToken: CSRF, hasFailed: true, next: '/' });
  });

  it('transmet next au formulaire, à l affichage comme après un échec ; invalide, il devient l accueil', async () => {
    const shown = async (url: string) => view(await app.inject({ method: 'GET', url })).next;
    expect(await shown('/login?next=%2Freviews%3Fpage%3D2')).toBe('/reviews?page=2');
    expect(await shown('/login?next=https%3A%2F%2Fevil.example')).toBe('/');
    expect(await shown('/login?next=%2Fa&next=%2Fb')).toBe('/');
    const fields = { username: 'alice', password: testPassword(), next: '/reviews' };
    expect(view(await post('/login', { fields })).next).toBe('/reviews');
  });
});

it("sans rendu, GET /login n'existe pas", async () => {
  expect((await app.inject({ method: 'GET', url: '/login' })).statusCode).toBe(404);
});

describe('POST /logout', () => {
  const logout = (cookie: string, csrf: string) => post('/logout', { cookie, fields: { _csrf: csrf } });
  function csrfOf(cookie: string): string {
    const { db, clock } = bench;
    const access = createWebAccess({ db, clock, sessions: SESSION_POLICY, mfaRequiredRoles: [] });
    return access.authenticate(cookie)?.csrfToken ?? '';
  }

  it.each([false, true])('ferme la session et efface le cookie (second facteur attendu : %s)', async (mfaPending) => {
    if (mfaPending) bench.grant(alice.id, 'admin');
    const { cookie } = bench.openSession(alice.id);
    const csrf = csrfOf(cookie);
    const response = await logout(cookie, csrf);
    expect(response.statusCode).toBe(303);
    expect(response.headers.location).toBe('/login');
    expect(setCookies(response)).toEqual([`__Host-lockmaster_session=; ${COOKIE_CLEARED}`]);
    expect(bench.sessionCount()).toBe(0);
    expect(bench.audit()).toMatchObject([{ action: 'session.logout', actor: alice.id, ip: '192.0.2.10' }]);
    expect((await logout(cookie, csrf)).statusCode).toBe(401);
  });

  it('exige le jeton CSRF de la session', async () => {
    const { cookie } = bench.openSession(alice.id);
    expect((await logout(cookie, CSRF)).statusCode).toBe(403);
    expect(bench.sessionCount()).toBe(1);
  });
});
