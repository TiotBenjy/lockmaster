import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { authenticateApiToken } from '#auth/api-tokens.js';
import type { AccessChange } from '#auth/identity/access-change.types.js';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { MINUTE_MS } from '#test/helpers/auth-bench.js';
import { DAY_MS, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// Administration des comptes, des groupes et des rôles (docs/02 §3.5, ADR-0010, SEC-08). Les 4 yeux ont leur propre
// fichier, test/security/SEC-18-four-eyes-access.test.ts.

const code = (value: string) => expect.objectContaining({ code: value });
const BREAK_GLASS = 'groupe-admin-global-secours';

let bench: IdentityBench;
let alice: string;
let carol: string;
let admin: IdentityCaller;

beforeEach(async () => {
  bench = new IdentityBench('identites');
  bench.addRepository('R1', 'debian');
  bench.addRepository('R2', 'alpine');
  alice = await bench.established('alice', 'admin');
  carol = await bench.established('carol');
  admin = bench.session(alice);
});
afterEach(() => bench.close());

const group = (name = 'equipe') => bench.service.createGroup(admin, { name, description: '' }).id;
const bind = (
  groupId: string,
  role: 'reader' | 'uploader' | 'auditor',
  repoId: string | null = null,
): AccessChange => ({
  kind: 'role.add',
  group: { kind: 'local', id: groupId },
  role,
  repoId,
});
const join = (groupId: string, accountId = carol): AccessChange => ({ kind: 'member.add', groupId, accountId });
const sessionsOf = (id: string) =>
  (bench.db.prepare('SELECT count(*) AS n FROM session WHERE user_id = ?').get(id) as { n: number }).n;
const actions = () => bench.auditActions();

describe('comptes', () => {
  const input = () => ({ username: 'dave', displayName: 'Dave', email: 'dave@example.org', password: testPassword() });

  it('crée un compte local sans aucun droit, sans secret dans l audit ni dans la réponse', async () => {
    const wanted = input();
    const created = await bench.service.createAccount(admin, wanted);
    expect(created).toMatchObject({ username: 'dave', email: 'dave@example.org', disabled: false, roles: [] });
    expect(JSON.stringify([created, bench.audit()])).not.toMatch(new RegExp(`${wanted.password}|scrypt`));
    expect(bench.audit().at(-1)).toMatchObject({ action: 'account.create', actor: alice, target: created.id });
  });

  it.each([
    ['nom déjà pris, casse ignorée', { username: 'CAROL' }, 'ACCOUNT_EXISTS'],
    ['nom non conforme', { username: '../etc' }, 'ACCOUNT_INVALID'],
    ['nom affiché trompeur', { displayName: 'Dave\u202e' }, 'ACCOUNT_INVALID'],
    ['nom affiché sans dessin', { displayName: '\u3164' }, 'ACCOUNT_INVALID'],
    ['adresse non conforme', { email: 'dave@' }, 'ACCOUNT_INVALID'],
    ['mot de passe court', { password: 'court' }, 'PASSWORD_WEAK'],
    ['mot de passe avec contrôle', { password: `${'x'.repeat(20)}\n` }, 'PASSWORD_INVALID'],
  ])('refuse : %s', async (_label, patch, expected) => {
    await expect(bench.service.createAccount(admin, { ...input(), ...patch })).rejects.toThrow(code(expected));
  });

  it('un nom en forme de secret reste admis : il est masqué dans l audit', async () => {
    await bench.service.createAccount(admin, { ...input(), username: 'lkm_dave' });
    expect(bench.audit().at(-1)?.details).toMatchObject({ username: '[texte masqué]' });
  });

  it('pagine la liste', () => {
    const first = bench.service.listAccounts({ after: undefined, limit: 1 });
    expect(first.items.map((account) => account.username)).toEqual(['alice']);
    const second = bench.service.listAccounts({ after: first.nextCursor ?? '', limit: 1 });
    expect(second).toMatchObject({ items: [{ username: 'carol' }], nextCursor: null });
  });

  it('modifie le profil, sans recopier les valeurs dans l audit ; sans changement, rien n est écrit', () => {
    bench.service.updateProfile(admin, carol, { email: 'carol@example.org' });
    expect(bench.audit().at(-1)).toMatchObject({ action: 'account.update', details: { fields: ['email'] } });
    const count = actions().length;
    bench.service.updateProfile(admin, carol, { email: 'carol@example.org' });
    expect(actions()).toHaveLength(count);
  });

  it('un compte d annuaire garde son profil et n a pas de mot de passe local', async () => {
    bench.moveToDirectory(carol);
    expect(() => bench.service.updateProfile(admin, carol, { displayName: 'x' })).toThrow(code('ACCOUNT_DIRECTORY'));
    await expect(bench.service.setPassword(admin, carol, testPassword())).rejects.toThrow(code('ACCOUNT_DIRECTORY'));
  });
});

describe('désactivation et mot de passe', () => {
  const createToken = () =>
    bench.service.createOwnToken(bench.session(carol), { name: 'CI', scopes: ['repo:read'], lifetimeMs: DAY_MS });
  const isAccepted = (token: string) =>
    authenticateApiToken(bench.db, `Bearer ${token}`, { now: bench.now(), maxDirectoryStalenessMs: 0 }) !== null;

  beforeEach(() => bench.grant(carol, 'reader'));

  it('la désactivation révoque sessions et jetons ; la réactivation ne les rend pas', () => {
    const { token } = createToken();
    bench.service.disableAccount(admin, carol);
    expect(sessionsOf(carol)).toBe(0);
    expect(actions().slice(-2)).toEqual(['session.revoke', 'account.disable']);
    bench.service.submit(admin, { kind: 'account.enable', accountId: carol });
    expect(bench.service.account(carol).disabled).toBe(false);
    expect(bench.elevatedAt(carol)).toBe(bench.now());
    expect(isAccepted(token)).toBe(false);
  });

  it('un nouveau mot de passe révoque sessions et jetons et lève le verrouillage', async () => {
    const { token } = createToken();
    bench.db.prepare('UPDATE account SET failed_logins = 3, locked_until = ? WHERE id = ?').run(bench.now() + 1, carol);
    const before = bench.account(carol).password_hash;
    await bench.service.setPassword(admin, carol, testPassword());
    expect(bench.account(carol)).toMatchObject({ failed_logins: 0, locked_until: null });
    expect(bench.account(carol).password_hash).not.toBe(before);
    expect(sessionsOf(carol)).toBe(0);
    expect(isAccepted(token)).toBe(false);
  });

  it('par un jeton : désactive un lecteur, jamais un admin', async () => {
    const bob = await bench.established('bob', 'admin');
    expect(() => bench.service.disableAccount(bench.token(alice), bob)).toThrow(code('SESSION_REQUIRED'));
    bench.service.disableAccount(bench.token(alice), carol);
    expect(bench.service.account(carol).disabled).toBe(true);
  });

  it('la CLI, sur l hôte, pose le mot de passe d un admin', async () => {
    await bench.service.setPassword({ kind: 'cli', actor: 'cli:root' }, alice, testPassword());
    expect(bench.audit().at(-1)).toMatchObject({ action: 'account.password_change', actor: 'cli:root', target: alice });
  });

  it('annule tout si l audit échoue', () => {
    const service = bench.serviceWithBrokenAudit('account.disable');
    expect(() => service.disableAccount(admin, carol)).toThrow('audit indisponible');
    expect(bench.service.account(carol).disabled).toBe(false);
  });
});

describe('rôles effectifs', () => {
  it('un rôle gagné ou perdu révoque les sessions de chaque membre ; seul un gain marque l élévation', () => {
    const groupId = group();
    bench.service.submit(admin, join(groupId));
    expect(bench.elevatedAt(carol)).toBeNull();
    bench.session(carol);
    bench.service.submit(admin, bind(groupId, 'uploader', 'R1'));
    expect(sessionsOf(carol)).toBe(0);
    expect(bench.elevatedAt(carol)).toBe(bench.now());

    const gainedAt = bench.now();
    bench.clock.advance(MINUTE_MS);
    bench.session(carol);
    bench.service.submit(admin, { kind: 'member.remove', groupId, accountId: carol });
    expect(sessionsOf(carol)).toBe(0);
    expect(bench.elevatedAt(carol)).toBe(gainedAt);
  });

  it('un rôle déjà tenu par un autre groupe ne change rien', () => {
    bench.grant(carol, 'uploader');
    bench.session(carol);
    const groupId = group();
    bench.service.submit(admin, bind(groupId, 'uploader'));
    bench.service.submit(admin, join(groupId));
    expect(sessionsOf(carol)).toBe(1);
    expect(bench.elevatedAt(carol)).toBeNull();
  });

  it('un rôle plus faible n est pas une élévation, un autre dépôt en est une', () => {
    bench.grant(carol, 'uploader', 'R1');
    const weaker = group('lecteurs');
    bench.service.submit(admin, bind(weaker, 'reader', 'R1'));
    bench.service.submit(admin, join(weaker));
    expect(bench.elevatedAt(carol)).toBeNull();
    bench.service.submit(admin, bind(weaker, 'reader', 'R2'));
    expect(bench.elevatedAt(carol)).toBe(bench.now());
  });

  it('un groupe d annuaire donne ses rôles à ses membres en cache, avec les mêmes effets', () => {
    bench.addDirectoryGroup('D1', 'Développeurs', carol);
    bench.session(carol);
    bench.service.bindRole(admin, { group: { kind: 'directory', id: 'D1' }, role: 'uploader', repo: 'debian' });
    expect(sessionsOf(carol)).toBe(0);
    expect(bench.service.account(carol).roles).toEqual([
      { role: 'uploader', repo: 'debian', group: { kind: 'directory', id: 'D1', name: 'Développeurs' } },
    ]);
  });

  it.each([
    ['admin sur un dépôt', { role: 'admin', repo: 'debian' }, 'ROLE_SCOPE_INVALID'],
    ['auditor sur un dépôt', { role: 'auditor', repo: 'debian' }, 'ROLE_SCOPE_INVALID'],
    ['dépôt inconnu', { role: 'reader', repo: 'absent' }, 'REPO_NOT_FOUND'],
  ] as const)('refuse %s', (_label, binding, expected) => {
    const ref = { kind: 'local', id: group() } as const;
    expect(() => bench.service.bindRole(admin, { group: ref, ...binding })).toThrow(code(expected));
  });

  it('refuse les doublons et les cibles inconnues', () => {
    const groupId = group();
    bench.service.submit(admin, bind(groupId, 'reader'));
    bench.service.submit(admin, join(groupId));
    expect(() => bench.service.submit(admin, bind(groupId, 'reader'))).toThrow(code('GROUP_ROLE_EXISTS'));
    expect(() => bench.service.submit(admin, join(groupId))).toThrow(code('GROUP_MEMBER_EXISTS'));
    expect(() => bench.service.submit(admin, join('absent'))).toThrow(code('GROUP_NOT_FOUND'));
    expect(() => bench.service.submit(admin, join(groupId, 'absent'))).toThrow(code('ACCOUNT_NOT_FOUND'));
    const remove: AccessChange = { kind: 'member.remove', groupId, accountId: alice };
    expect(() => bench.service.submit(admin, remove)).toThrow(code('GROUP_MEMBER_NOT_FOUND'));
    const unbind: AccessChange = { kind: 'role.remove', bindingId: 'absent' };
    expect(() => bench.service.submit(admin, unbind)).toThrow(code('GROUP_ROLE_NOT_FOUND'));
  });
});

describe('groupes', () => {
  it('se créent, se renomment et se suppriment ; un nom déjà pris est refusé', () => {
    const groupId = group('Équipe CI');
    expect(() => group('Équipe CI')).toThrow(code('GROUP_EXISTS'));
    expect(() => group('\u00c9QUIPE\u00a0 CI ')).toThrow(code('GROUP_EXISTS'));
    expect(() => group('a\u200bb')).toThrow(code('GROUP_INVALID'));
    expect(() => bench.service.updateGroup(admin, groupId, { name: '\u0430dmins' })).toThrow(code('GROUP_INVALID'));
    bench.service.updateGroup(admin, groupId, { name: 'Intégration' });
    expect(bench.service.group(groupId)).toMatchObject({ name: 'Intégration', privileged: false, breakGlass: false });
    expect(bench.service.submit(admin, { kind: 'group.delete', groupId })).toEqual({ status: 'applied' });
    expect(() => bench.service.group(groupId)).toThrow(code('GROUP_NOT_FOUND'));
  });
});

describe('groupes de secours et dernier administrateur', () => {
  it('un groupe de secours garde son rôle admin, son nom et son existence', () => {
    bench.grant(alice, 'admin', null, true);
    const session = bench.session(alice);
    const groupId = bench.groupId(BREAK_GLASS);
    const bindingId = bench.service.group(groupId).roles[0]?.id ?? '';
    const protectedError = code('BREAK_GLASS_PROTECTED');
    expect(() => bench.service.submit(session, { kind: 'role.remove', bindingId })).toThrow(protectedError);
    expect(() => bench.service.submit(session, { kind: 'group.delete', groupId })).toThrow(protectedError);
    expect(() => bench.service.updateGroup(session, groupId, { name: 'autre' })).toThrow(protectedError);
  });

  it('seul init crée un groupe de secours, et son nom lui est réservé', () => {
    expect(bench.service.group(group()).breakGlass).toBe(false);
    for (const name of ['Admins-Secours', 'admins-secours ', 'admins secours', '\uff41dmins-secours']) {
      expect(() => group(name)).toThrow(code('BREAK_GLASS_PROTECTED'));
    }
    // Un a cyrillique n'est pas un a latin : refusé parce que le nom mêle deux alphabets.
    expect(() => group('\u0430dmins-secours')).toThrow(code('GROUP_INVALID'));
  });

  it("n'y admet pas un compte d'annuaire", () => {
    bench.grant(alice, 'admin', null, true);
    bench.moveToDirectory(carol);
    expect(() => bench.service.submit(bench.session(alice), join(bench.groupId(BREAK_GLASS)))).toThrow(
      code('BREAK_GLASS_LOCAL_ONLY'),
    );
  });

  it('ne désactive jamais le dernier admin local actif, même si un admin d annuaire reste', async () => {
    expect(() => bench.service.disableAccount(admin, alice)).toThrow(code('LAST_ADMIN'));
    const bob = await bench.established('bob', 'admin');
    bench.moveToDirectory(bob);
    expect(() => bench.service.disableAccount(admin, alice)).toThrow(code('LAST_ADMIN'));
    expect(bench.service.account(alice).disabled).toBe(false);
  });

  it.each([
    ['le retrait du rôle', () => ({ kind: 'role.remove', bindingId: bench.adminBinding() }) as const],
    ['la suppression du groupe', () => ({ kind: 'group.delete', groupId: bench.adminGroup() }) as const],
    ['le retrait du membre', () => ({ kind: 'member.remove', groupId: bench.adminGroup(), accountId: alice }) as const],
  ])('%s qui la priverait de tout admin ne s applique pas, même après le délai', (_label, change) => {
    const id = bench.request(admin, change());
    bench.clock.advance(DAY_MS);
    expect(bench.service.settle()).toBe(1);
    expect(bench.requestState(id)).toBe('stale');
    expect(bench.service.account(alice).roles).toMatchObject([{ role: 'admin' }]);
  });
});

describe('jetons personnels (SEC-08)', () => {
  const input = { name: 'CI', scopes: ['repo:read:debian'], lifetimeMs: DAY_MS };

  beforeEach(() => bench.grant(carol, 'reader', 'R1'));

  it('se créent depuis une session, pour soi, dans la limite de ses droits du moment', () => {
    const caller = bench.session(carol);
    const created = bench.service.createOwnToken(caller, input);
    expect(created.token).toMatch(/^lkm_/);
    const listed = bench.service.ownTokens(caller);
    expect(listed).toMatchObject([{ id: created.id, username: 'carol', scopes: ['repo:read:debian'] }]);
    expect(JSON.stringify([listed, bench.audit()])).not.toContain(created.token);
    for (const scope of ['pkg:upload:debian', 'repo:read:alpine', 'repo:read:absent', 'user:manage']) {
      const attempt = () => bench.service.createOwnToken(caller, { ...input, scopes: [scope] });
      expect(attempt).toThrow(code('TOKEN_SCOPE_DENIED'));
    }
  });

  it('jamais depuis un jeton', () => {
    expect(() => bench.service.createOwnToken(bench.token(carol), input)).toThrow(code('SESSION_REQUIRED'));
  });

  it('expiration obligatoire et bornée', () => {
    const attempt = (lifetimeMs: number) => () =>
      bench.service.createOwnToken(bench.session(carol), { ...input, lifetimeMs });
    expect(attempt(0)).toThrow(code('TOKEN_INVALID'));
    expect(attempt(367 * DAY_MS)).toThrow(code('TOKEN_INVALID'));
  });

  it('un admin voit et révoque ceux des autres ; celui d un autre compte vaut inconnu', () => {
    const { id } = bench.service.createOwnToken(bench.session(carol), input);
    expect(bench.service.accountTokens(carol)).toMatchObject([{ id }]);
    const unknown = code('TOKEN_NOT_FOUND');
    expect(() => bench.service.revokeOwnToken(admin, id)).toThrow(unknown);
    expect(() => bench.service.revokeAccountToken(admin, alice, id)).toThrow(unknown);
    bench.service.revokeAccountToken(admin, carol, id);
    expect(bench.service.accountTokens(carol)[0]?.revokedAt).toBe(bench.now());
  });
});
