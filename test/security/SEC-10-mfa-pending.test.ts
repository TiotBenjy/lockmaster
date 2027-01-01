import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createWebAccess } from '#auth/web-access.js';
import { buildServer } from '#http/server.js';
import { AuthBench, SESSION_POLICY } from '#test/helpers/auth-bench.js';
import { testDeps } from '#test/helpers/deps.js';

// SEC-10 : une session dont le second facteur n'est pas validé n'accède qu'à /login/mfa et /logout. Un admin
// qui n'a donné que son mot de passe n'a donc aucun droit, quelle que soit la façon dont une route se déclare.

let bench: AuthBench;
let app: FastifyInstance;
let cookie: string;
let verifiedCookie: string;

beforeEach(async () => {
  bench = new AuthBench('sec-10-mfa');
  bench.addRepository('R1', 'debian');
  const admin = await bench.addAccount('admin');
  bench.grant(admin.id, 'admin', null, true);
  cookie = bench.openSession(admin.id).cookie;
  verifiedCookie = bench.openSession(admin.id, { mfaMethod: 'totp' }).cookie;
  app = await buildServer(testDeps(), {
    webAccess: createWebAccess({
      db: bench.db,
      clock: bench.clock,
      sessions: SESSION_POLICY,
      mfaRequiredRoles: ['admin', 'maintainer'],
    }),
    register: (instance) => {
      const answer = async () => 'ok';
      instance.get('/login/mfa', { config: { mfaPending: true } }, answer);
      instance.get('/reglages', { config: { perm: 'settings:manage' } }, answer);
      instance.get('/repos/:repo', { config: { perm: 'repo:read', repoParam: 'repo' } }, answer);
      instance.get('/vulns', { config: { perm: 'repo:read', anyRepo: true } }, answer);
      instance.get('/file', { config: { perm: 'review:decide', anyRepo: true, readAlternative: true } }, answer);
    },
  });
});
afterEach(async () => {
  await app.close();
  bench.close();
});

const get = (url: string, sessionCookie?: string) =>
  app.inject({ method: 'GET', url, headers: sessionCookie === undefined ? {} : { cookie: sessionCookie } });

describe('SEC-10 : session en attente du second facteur', () => {
  it.each(['/reglages', '/repos/debian', '/vulns', '/file'])(
    '%s : 403 MFA_REQUIRED, puis 200 une fois validé',
    async (url) => {
      const refused = await get(url, cookie);
      expect(refused.statusCode).toBe(403);
      expect(refused.json()).toMatchObject({ error: { code: 'MFA_REQUIRED' } });
      expect((await get(url, verifiedCookie)).statusCode).toBe(200);
    },
  );

  it('atteint /login/mfa, qui exige tout de même une session', async () => {
    expect((await get('/login/mfa', cookie)).statusCode).toBe(200);
    expect((await get('/login/mfa')).statusCode).toBe(401);
  });

  it("le serveur refuse de démarrer si une autre route s'ouvre à une session en attente", async () => {
    const register = (instance: FastifyInstance) => {
      instance.get('/me', { config: { mfaPending: true } }, async () => 'ok');
    };
    await expect(buildServer(testDeps(), { register })).rejects.toMatchObject({ code: 'ROUTE_WITHOUT_PERMISSION' });
  });
});
