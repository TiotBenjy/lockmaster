import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { registerIdentityRoutes } from '#http/identity/routes.js';
import { DAY_MS, IdentityBench } from '#test/helpers/identity-bench.js';
import { bearerOf, identityServer } from '#test/helpers/identity-server.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-08 : un jeton d'API volé ne donne jamais plus que les droits du moment de son propriétaire, et ne permet ni
// d'en créer un autre, ni de prendre un compte, ni d'élever quelqu'un.

const input = { name: 'CI', scopes: ['user:manage'], lifetimeMs: DAY_MS };
const code = (value: string) => expect.objectContaining({ code: value });

let bench: IdentityBench;
let app: FastifyInstance;
let alice: string;
let bob: string;

beforeEach(async () => {
  bench = new IdentityBench('sec-08');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  app = await identityServer(bench, (instance) => registerIdentityRoutes(instance, bench.service));
});
afterEach(async () => {
  await app.close();
  bench.close();
});

const listUsers = async (headers: { authorization: string }) =>
  (await app.inject({ method: 'GET', url: '/api/v1/users', headers })).statusCode;

describe('SEC-08 : création de jetons', () => {
  it("aucune route de l'API n'en crée, pour soi ni pour un autre", async () => {
    const headers = bearerOf(bench, 'alice');
    for (const url of ['/api/v1/tokens', '/api/v1/me/tokens', `/api/v1/users/${alice}/tokens`]) {
      expect((await app.inject({ method: 'POST', url, headers, payload: input })).statusCode).toBe(404);
    }
    const payload = { name: 'CI', scopes: ['user:manage'], expiresInDays: 1 };
    expect((await app.inject({ method: 'POST', url: '/me/tokens', headers, payload })).statusCode).toBe(401);
  });

  it('refuse une session dont le second facteur est attendu', () => {
    const { id } = bench.openSession(alice);
    const caller: IdentityCaller = { kind: 'session', accountId: alice, sessionId: id, ip: null };
    expect(() => bench.service.createOwnToken(caller, input)).toThrow(code('SESSION_REQUIRED'));
  });

  it('refuse un compte de secours', async () => {
    const rescue = await bench.established('secours');
    bench.grant(rescue, 'admin', null, true);
    expect(() => bench.service.createOwnToken(bench.session(rescue), input)).toThrow(code('TOKEN_BREAK_GLASS'));
  });
});

describe('SEC-08 : droits et révocation', () => {
  it('le jeton perd un droit en même temps que son propriétaire', async () => {
    const headers = bearerOf(bench, 'alice');
    expect(await listUsers(headers)).toBe(200);
    const removal = { kind: 'member.remove', groupId: bench.adminGroup(), accountId: alice } as const;
    bench.service.approve(bench.session(alice), bench.request(bench.session(bob), removal));
    expect(await listUsers(headers)).toBe(403);
  });

  it('un nouveau mot de passe ou une désactivation révoque tous les jetons du compte', async () => {
    const byPassword = bearerOf(bench, 'alice');
    await bench.service.setPassword({ kind: 'cli', actor: 'cli:test' }, alice, testPassword());
    expect(await listUsers(byPassword)).toBe(401);
    const byDisabling = bearerOf(bench, 'alice');
    bench.service.disableAccount(bench.session(bob), alice);
    bench.db.prepare('UPDATE account SET disabled = 0 WHERE id = ?').run(alice);
    expect(await listUsers(byDisabling)).toBe(401);
  });
});
