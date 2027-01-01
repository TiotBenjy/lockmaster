import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { ApiAccess } from '#auth/api-access.types.js';
import { buildServer } from '#http/server.js';
import { FakeWebAccess } from '#test/fakes/web-access.js';
import { testDeps } from '#test/helpers/deps.js';

// Contrôle d'accès de l'interface web (docs/02 §3.5) : hors /api/v1, seul le cookie compte et le Bearer est
// ignoré ; sous /api/v1, l'inverse. Sans contrôle injecté, toute route non publique reste refusée.

const COOKIE = '__Host-lockmaster=session-de-test';
const BEARER = 'Bearer jeton-de-test';

const apiAccess: ApiAccess = {
  authenticate: (authorization) =>
    authorization === BEARER ? { kind: 'token', tokenId: 't', userId: 'ci', scopes: [] } : null,
  allows: () => true,
  allowsSomewhere: () => true,
};

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

function registerRoutes(instance: FastifyInstance): void {
  const repoRoute = { config: { perm: 'repo:read', repoParam: 'repo' } } as const;
  instance.get('/repos/:repo', repoRoute, async (request) => ({
    web: request.webPrincipal?.userId ?? null,
    api: request.principal?.userId ?? null,
  }));
  instance.get('/vulns', { config: { perm: 'repo:read', anyRepo: true } }, async () => 'liste');
  instance.get('/reglages', { config: { perm: 'system:read' } }, async () => 'SECRET');
  instance.get('/api/v1/repos/:repo', repoRoute, async (request) => ({
    web: request.webPrincipal?.userId ?? null,
    api: request.principal?.userId ?? null,
  }));
}

async function startServer(webAccess: FakeWebAccess | undefined): Promise<FastifyInstance> {
  const options = { access: apiAccess, register: registerRoutes };
  app = await buildServer(testDeps(), webAccess === undefined ? options : { ...options, webAccess });
  return app;
}

function signedIn(): FakeWebAccess {
  const webAccess = new FakeWebAccess();
  webAccess.signIn(COOKIE, [{ permission: 'repo:read', repo: 'debian' }]);
  return webAccess;
}

async function statusOf(url: string, headers: Record<string, string>, webAccess?: FakeWebAccess): Promise<number> {
  const server = await startServer(webAccess);
  return (await server.inject({ method: 'GET', url, headers })).statusCode;
}

describe("routes de l'interface web", () => {
  it('sans contrôle injecté, refuse même avec un cookie et un Bearer valides (401)', async () => {
    expect(await statusOf('/repos/debian', { cookie: COOKIE, authorization: BEARER })).toBe(401);
  });

  it("admet l'appelant reconnu par son cookie et le remet à la route", async () => {
    const server = await startServer(signedIn());
    const res = await server.inject({ method: 'GET', url: '/repos/debian', headers: { cookie: COOKIE } });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ web: COOKIE, api: null });
  });

  it('ignore le Bearer (401)', async () => {
    expect(await statusOf('/repos/debian', { authorization: BEARER }, signedIn())).toBe(401);
  });

  it('refuse un cookie inconnu (401)', async () => {
    expect(await statusOf('/repos/debian', { cookie: 'autre=1' }, signedIn())).toBe(401);
  });

  it.each([
    ['un autre dépôt', '/repos/autre', 403],
    ['une permission absente', '/reglages', 403],
    ['une liste filtrée par dépôt', '/vulns', 200],
  ])('applique la permission déclarée : %s', async (_label, url, status) => {
    expect(await statusOf(url, { cookie: COOKIE }, signedIn())).toBe(status);
  });
});

describe('routes /api/v1', () => {
  it('ignorent le cookie (401)', async () => {
    expect(await statusOf('/api/v1/repos/debian', { cookie: COOKIE }, signedIn())).toBe(401);
  });

  it('ne connaissent que le porteur du jeton, même accompagné d un cookie', async () => {
    const server = await startServer(signedIn());
    const headers = { cookie: COOKIE, authorization: BEARER };
    const res = await server.inject({ method: 'GET', url: '/api/v1/repos/debian', headers });
    expect(res.json()).toEqual({ web: null, api: 'ci' });
  });
});
