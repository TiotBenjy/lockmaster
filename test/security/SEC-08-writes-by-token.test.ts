import { connect } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { IdentityCaller, IdentityService } from '#auth/identity/identity.types.js';
import { registerIdentityRoutes } from '#http/identity/routes.js';
import { DAY_MS, HOST, IdentityBench } from '#test/helpers/identity-bench.js';
import { bearerOf, identityServer, sessionHeaders } from '#test/helpers/identity-server.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-08 : un jeton `user:manage` volé ne fabrique ni compte, ni groupe, ni droit ; il lit, désactive un compte
// ordinaire et révoque un jeton. L'autorisation est relue au début de chaque transaction d'écriture, et un compte
// qui gagne un pouvoir de décision perd les jetons créés avant.

const code = (value: string) => expect.objectContaining({ code: value });

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;
let groupId: string;

beforeEach(async () => {
  bench = new IdentityBench('sec-08-ecritures');
  bench.addRepository('R1', 'debian');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  groupId = bench.service.createGroup(bench.session(alice), { name: 'equipe', description: '' }).id;
});
afterEach(() => bench.close());

const newAccount = () => ({ username: 'mallory', displayName: '', email: '', password: testPassword() });

/** Écritures réservées à une session d'admin ; `async` : un refus synchrone devient un rejet. */
const SESSION_ONLY: [string, (service: IdentityService, caller: IdentityCaller) => Promise<unknown>][] = [
  ['création de compte', async (service, caller) => service.createAccount(caller, newAccount())],
  ['adresse', async (service, caller) => service.updateProfile(caller, carol, { email: 'x@example.org' })],
  ['nom affiché', async (service, caller) => service.updateProfile(caller, carol, { displayName: 'Carole' })],
  ['mot de passe', async (service, caller) => service.setPassword(caller, carol, testPassword())],
  ['création de groupe', async (service, caller) => service.createGroup(caller, { name: 'ops', description: '' })],
  ['nom de groupe', async (service, caller) => service.updateGroup(caller, groupId, { name: 'ops' })],
  [
    'ajout de membre',
    async (service, caller) => service.submit(caller, { kind: 'member.add', groupId, accountId: carol }),
  ],
  [
    'liaison de rôle',
    async (service, caller) =>
      service.bindRole(caller, { group: { kind: 'local', id: groupId }, role: 'auditor', repo: null }),
  ],
  ['suppression de groupe', async (service, caller) => service.submit(caller, { kind: 'group.delete', groupId })],
];
/** Écritures permises aussi à un jeton. */
const BY_TOKEN: [string, (service: IdentityService, caller: IdentityCaller) => Promise<unknown>][] = [
  ['désactivation', async (service, caller) => service.disableAccount(caller, carol)],
  [
    'révocation de jeton',
    async (service, caller) => {
      const [token] = service.accountTokens(carol);
      service.revokeAccountToken(caller, carol, token?.id ?? '');
    },
  ],
];

describe('ce qu un jeton user:manage peut écrire', () => {
  it.each(SESSION_ONLY)('refusé : %s', async (_label, write) => {
    const token = bench.token(alice);
    const before = bench.audit().length;
    await expect(write(bench.service, token)).rejects.toThrow(code('SESSION_REQUIRED'));
    expect(bench.audit()).toHaveLength(before);
  });

  it('refusé : réactivation, même d un compte sans rôle', () => {
    bench.service.disableAccount(bench.session(alice), carol);
    const change = { kind: 'account.enable', accountId: carol } as const;
    expect(() => bench.service.submit(bench.token(alice), change)).toThrow(code('SESSION_REQUIRED'));
  });

  it.each(BY_TOKEN)('permis : %s', async (_label, write) => {
    bench.token(carol);
    await expect(write(bench.service, bench.token(alice))).resolves.toBeUndefined();
  });
});

describe('autorisation relue dans la transaction', () => {
  const loseRole = () =>
    bench.db.prepare('DELETE FROM local_group_member WHERE account_id = ? AND group_id <> ?').run(alice, groupId);

  it.each([...SESSION_ONLY, ...BY_TOKEN])(
    '%s : session fermée, rôle perdu ou compte désactivé',
    async (_label, write) => {
      bench.token(carol);
      const before = bench.audit().length;
      const closed: IdentityCaller = { kind: 'session', accountId: alice, sessionId: 'f'.repeat(64), ip: null };
      await expect(write(bench.service, closed)).rejects.toThrow(code('SESSION_REQUIRED'));
      const session = bench.session(alice);
      loseRole();
      await expect(write(bench.service, session)).rejects.toThrow(code('ACCESS_DENIED'));
      bench.db.prepare('UPDATE account SET disabled = 1 WHERE id = ?').run(alice);
      await expect(write(bench.service, session)).rejects.toThrow(code('SESSION_REQUIRED'));
      expect(bench.audit()).toHaveLength(before);
    },
  );

  it.each([
    ['révoqué', (id: string) => bench.db.prepare('UPDATE api_token SET revoked_at = 1 WHERE id = ?').run(id)],
    ['expiré', () => bench.clock.advance(DAY_MS)],
    [
      'sans la portée',
      (id: string) => bench.db.prepare(`UPDATE api_token SET scopes = '["repo:read"]' WHERE id = ?`).run(id),
    ],
    ['d un compte rétrogradé', loseRole],
    ['d un compte désactivé', () => bench.db.prepare('UPDATE account SET disabled = 1 WHERE id = ?').run(alice)],
  ])('un jeton %s ne désactive plus personne', (_label, invalidate) => {
    const token = bench.token(alice);
    if (token.kind !== 'token') throw new Error('jeton attendu');
    invalidate(token.tokenId);
    expect(() => bench.service.disableAccount(token, carol)).toThrow(code('ACCESS_DENIED'));
    expect(bench.service.account(carol).disabled).toBe(false);
  });
});

it.each([
  ['création de compte', () => bench.service.createAccount(bench.session(alice), newAccount())],
  ['mot de passe', () => bench.service.setPassword(bench.session(alice), carol, testPassword())],
])('%s : un admin désactivé pendant le calcul scrypt n écrit rien', async (_label, write) => {
  const before = bench.account(carol).password_hash;
  const pending = write();
  bench.service.disableAccount(bench.session(bob), alice);
  await expect(pending).rejects.toThrow(code('SESSION_REQUIRED'));
  expect(bench.auditActions()).not.toContain('account.create');
  expect(bench.account(carol).password_hash).toBe(before);
});

describe('par HTTP', () => {
  let app: FastifyInstance;
  beforeEach(async () => {
    app = await identityServer(bench, (instance) => registerIdentityRoutes(instance, bench.service));
  });
  afterEach(() => app.close());

  it('un jeton désactive un compte mais ne le réactive pas', async () => {
    const headers = bearerOf(bench, 'alice');
    const patch = (payload: object) => app.inject({ method: 'PATCH', url: `/api/v1/users/${carol}`, headers, payload });
    expect((await patch({ disabled: true })).statusCode).toBe(200);
    for (const payload of [{ disabled: false }, { email: 'x@example.org' }]) {
      const refused = await patch(payload);
      expect([refused.statusCode, refused.json().error.code]).toEqual([403, 'SESSION_REQUIRED']);
    }
  });

  it('un admin désactivé pendant l envoi du corps n écrit plus rien', async () => {
    await app.listen({ port: 0, host: '127.0.0.1' });
    const address = app.server.address();
    if (address === null || typeof address === 'string') throw new Error('port attendu');
    const headers = sessionHeaders(bench, alice);
    const body = JSON.stringify(newAccount());
    const head = [
      'POST /admin/users HTTP/1.1',
      'Host: localhost',
      ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
      'Content-Type: application/json',
      `Content-Length: ${body.length}`,
      'Connection: close',
    ].join('\r\n');
    const socket = connect(address.port, '127.0.0.1');
    let answer = '';
    socket.on('data', (chunk) => {
      answer += chunk;
    });
    const closed = new Promise((resolve) => socket.on('close', resolve));
    const accepted = new Promise((resolve) => app.server.once('request', resolve));
    socket.write(`${head}\r\n\r\n${body.slice(0, 5)}`);
    await accepted;
    await new Promise((resolve) => setImmediate(resolve));
    bench.service.disableAccount(bench.session(bob), alice);
    socket.write(body.slice(5));
    await closed;
    expect(answer).toMatch(/^HTTP\/1\.1 403 /);
    expect(
      bench.service.listAccounts({ after: undefined, limit: 10 }).items.map((item) => item.username),
    ).not.toContain('mallory');
  });
});

describe('jetons d un compte qui gagne un pouvoir de décision', () => {
  const activeTokens = (id: string) => bench.service.accountTokens(id).filter((token) => token.revokedAt === null);
  const approve = (change: Parameters<IdentityService['submit']>[1]) =>
    bench.service.approve(bench.session(bob), bench.request(bench.session(alice), change));

  beforeEach(() => {
    bench.grant(carol, 'uploader', 'R1');
    bench.token(carol, ['pkg:upload']);
  });

  it.each(['admin', 'maintainer'] as const)('révoqués à la liaison de %s à son groupe', (role) => {
    bench.service.submit(bench.session(alice), { kind: 'member.add', groupId, accountId: carol });
    expect(activeTokens(carol)).toHaveLength(1);
    approve({ kind: 'role.add', group: { kind: 'local', id: groupId }, role, repoId: null });
    expect(activeTokens(carol)).toEqual([]);
    expect(bench.audit()).toContainEqual(
      expect.objectContaining({
        action: 'token.revoke_all',
        target: carol,
        details: expect.objectContaining({ count: 1 }),
      }),
    );
  });

  it('révoqués quand un maintainer devient admin', () => {
    bench.grant(carol, 'maintainer');
    approve({ kind: 'member.add', groupId: bench.adminGroup(), accountId: carol });
    expect(activeTokens(carol)).toEqual([]);
  });

  it('révoqués à l entrée dans un groupe de secours, même sans rôle', () => {
    bench.grant(bob, 'admin', null, true);
    const rescue = bench.groupId('groupe-admin-global-secours');
    bench.db.prepare('DELETE FROM group_role WHERE local_group_id = ?').run(rescue);
    approve({ kind: 'member.add', groupId: rescue, accountId: carol });
    expect(activeTokens(carol)).toEqual([]);
  });

  it('gardés pour un rôle sans pouvoir de décision ou un rôle perdu', () => {
    bench.grant(carol, 'maintainer');
    const maintainers = bench.groupId('groupe-maintainer-global-normal');
    bench.service.submit(bench.session(alice), { kind: 'member.add', groupId, accountId: carol });
    bench.service.bindRole(bench.session(alice), {
      group: { kind: 'local', id: groupId },
      role: 'auditor',
      repo: null,
    });
    approve({ kind: 'member.remove', groupId: maintainers, accountId: carol });
    expect(activeTokens(carol)).toHaveLength(1);
  });

  it('un compte créé par l hôte garde les siens tant que rien ne change', () => {
    expect(() => bench.service.submit(HOST, { kind: 'account.enable', accountId: carol })).toThrow(
      code('ACCOUNT_NOT_DISABLED'),
    );
    expect(activeTokens(carol)).toHaveLength(1);
  });
});
