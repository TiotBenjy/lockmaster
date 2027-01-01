import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { DAY_MS, HOST, HOUR_MS, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-18 : un administrateur seul ne peut ni nommer un autre admin ou maintainer, ni toucher à un groupe qui en
// porte le rôle. Chaque essai de contournement connu a son test : rien ne doit s'appliquer avant l'approbation
// d'un autre admin, dont la session et le rôle sont relus à cet instant.

const ADMINS = 'groupe-admin-global-normal';
const code = (value: string) => expect.objectContaining({ code: value });

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;
let aliceSession: IdentityCaller;
let bobSession: IdentityCaller;

beforeEach(async () => {
  bench = new IdentityBench('sec-18');
  bench.addRepository('R1', 'debian');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  aliceSession = bench.session(alice);
  bobSession = bench.session(bob);
});
afterEach(() => bench.close());

const addToAdmins = (accountId: string) => ({ kind: 'member.add', groupId: bench.groupId(ADMINS), accountId }) as const;
const plainGroup = (name = 'equipe') => bench.service.createGroup(aliceSession, { name, description: '' }).id;

describe('changements soumis aux 4 yeux', () => {
  it.each(['admin', 'maintainer'] as const)('lier %s à un groupe attend une approbation', (role) => {
    const group = { kind: 'local', id: plainGroup() } as const;
    bench.service.submit(aliceSession, { kind: 'member.add', groupId: group.id, accountId: carol });
    const id = bench.request(aliceSession, { kind: 'role.add', group, role, repoId: null });
    expect(bench.service.account(carol).roles).toEqual([]);
    bench.service.approve(bobSession, id);
    expect(bench.service.account(carol).roles).toMatchObject([{ role, repo: null }]);
  });

  it('maintainer limité à un dépôt aussi, et le retrait comme l ajout', () => {
    const group = { kind: 'local', id: plainGroup() } as const;
    const id = bench.request(aliceSession, { kind: 'role.add', group, role: 'maintainer', repoId: 'R1' });
    bench.service.approve(bobSession, id);
    const [binding] = bench.service.group(group.id).roles;
    const removal = bench.request(aliceSession, { kind: 'role.remove', bindingId: binding?.id ?? '' });
    expect(bench.service.group(group.id).roles).toHaveLength(1);
    bench.service.approve(bobSession, removal);
    expect(bench.service.group(group.id).roles).toEqual([]);
  });

  it('ajouter, retirer un membre et supprimer un groupe privilégié', () => {
    const groupId = bench.groupId(ADMINS);
    const added = bench.request(aliceSession, addToAdmins(carol));
    expect(bench.isMember(groupId, carol)).toBe(false);
    bench.service.approve(bobSession, added);
    expect(bench.isMember(groupId, carol)).toBe(true);
    const removed = bench.request(aliceSession, { kind: 'member.remove', groupId, accountId: carol });
    expect(bench.isMember(groupId, carol)).toBe(true);
    bench.service.approve(bobSession, removed);
    expect(bench.isMember(groupId, carol)).toBe(false);
    bench.request(aliceSession, { kind: 'group.delete', groupId });
    expect(bench.service.group(groupId).members).toHaveLength(2);
  });

  it("ajouter un compte existant au groupe de secours, même si le groupe n'a plus son rôle", async () => {
    bench.grant(alice, 'admin', null, true);
    const groupId = bench.groupId('groupe-admin-global-secours');
    bench.db.prepare('DELETE FROM group_role WHERE local_group_id = ?').run(groupId);
    bench.request(aliceSession, { kind: 'member.add', groupId, accountId: carol });
    expect(bench.isMember(groupId, carol)).toBe(false);
  });

  it.each(['reader', 'uploader', 'auditor'] as const)(
    '%s, sans pouvoir de décision, s applique tout de suite',
    (role) => {
      const group = { kind: 'local', id: plainGroup() } as const;
      expect(bench.service.submit(aliceSession, { kind: 'role.add', group, role, repoId: null })).toEqual({
        status: 'applied',
      });
    },
  );
});

describe('qui approuve', () => {
  it('jamais le demandeur, même depuis une autre session', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(() => bench.service.approve(bench.session(alice), id)).toThrow(code('ACCESS_FOUR_EYES'));
    expect(bench.requestState(id)).toBe('pending');
  });

  it('jamais un jeton, ni pour demander ni pour approuver', () => {
    expect(() => bench.service.submit(bench.token(alice), addToAdmins(carol))).toThrow(code('SESSION_REQUIRED'));
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(() => bench.service.approve(bench.token(bob), id)).toThrow(code('SESSION_REQUIRED'));
  });

  it('relit la session : fermée, expirée, ou sans second facteur', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    const pendingMfa = bench.openSession(bob);
    const withoutMfa: IdentityCaller = { kind: 'session', accountId: bob, sessionId: pendingMfa.id, ip: null };
    expect(() => bench.service.approve(withoutMfa, id)).toThrow(code('SESSION_REQUIRED'));
    bench.db.prepare('DELETE FROM session').run();
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('SESSION_REQUIRED'));
    const fresh = bench.session(bob);
    bench.clock.advance(HOUR_MS);
    expect(() => bench.service.approve(fresh, id)).toThrow(code('SESSION_REQUIRED'));
  });

  it("n'accepte pas la session d'un autre compte", () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    if (aliceSession.kind !== 'session') throw new Error('session attendue');
    const borrowed: IdentityCaller = { ...aliceSession, accountId: bob };
    expect(() => bench.service.approve(borrowed, id)).toThrow(code('SESSION_REQUIRED'));
  });

  it('relit le rôle et la désactivation', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.db.prepare('DELETE FROM local_group_member WHERE account_id = ?').run(bob);
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_DENIED'));
    bench.db.prepare('UPDATE account SET disabled = 1 WHERE id = ?').run(bob);
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('SESSION_REQUIRED'));
    expect(bench.isMember(bench.groupId(ADMINS), carol)).toBe(false);
  });

  it('refuse un approbateur créé ou élevé depuis moins de 24 heures', () => {
    bench.service.approve(bobSession, bench.request(aliceSession, addToAdmins(carol)));
    const id = bench.request(aliceSession, { kind: 'group.delete', groupId: bench.groupId(ADMINS) });
    expect(() => bench.service.approve(bench.session(carol), id)).toThrow(code('ACCESS_APPROVER_RECENT'));
  });
});

describe('contournements', () => {
  it('un compte créé par le demandeur ne peut pas approuver pour lui', async () => {
    const account = { username: 'double', displayName: '', email: '', password: testPassword() };
    const double = await bench.service.createAccount(aliceSession, account);
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(() => bench.service.approve(bench.session(double.id), id)).toThrow(code('ACCESS_DENIED'));
    const uploaders = { kind: 'local', id: plainGroup() } as const;
    bench.service.submit(aliceSession, { kind: 'role.add', group: uploaders, role: 'uploader', repoId: null });
    bench.service.submit(aliceSession, { kind: 'member.add', groupId: uploaders.id, accountId: double.id });
    bench.clock.advance(2 * DAY_MS);
    expect(() => bench.service.approve(bench.session(double.id), id)).toThrow(code('ACCESS_DENIED'));
    expect(bench.requestState(id)).toBe('pending');
  });

  it('un groupe rempli pendant que son rôle attend périme la demande', () => {
    const group = { kind: 'local', id: plainGroup() } as const;
    const id = bench.request(aliceSession, { kind: 'role.add', group, role: 'admin', repoId: null });
    bench.service.submit(aliceSession, { kind: 'member.add', groupId: group.id, accountId: carol });
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
    expect(bench.requestState(id)).toBe('stale');
    expect(bench.service.account(carol).roles).toEqual([]);
  });

  it('un groupe rempli avant la demande est montré à l approbateur', () => {
    const group = { kind: 'local', id: plainGroup() } as const;
    bench.service.submit(aliceSession, { kind: 'member.add', groupId: group.id, accountId: carol });
    bench.request(aliceSession, { kind: 'role.add', group, role: 'admin', repoId: null });
    const [request] = bench.service.listRequests('pending').items;
    expect(request?.summary).toMatchObject({
      role: { role: 'admin', repo: null },
      members: [{ accountId: carol, username: 'carol' }],
    });
  });

  it('deux demandes combinées : la première appliquée périme la seconde', () => {
    const groupId = plainGroup();
    const group = { kind: 'local', id: groupId } as const;
    bench.service.approve(
      bobSession,
      bench.request(aliceSession, { kind: 'role.add', group, role: 'maintainer', repoId: 'R1' }),
    );
    const member = bench.request(aliceSession, { kind: 'member.add', groupId, accountId: carol });
    const role = bench.request(aliceSession, { kind: 'role.add', group, role: 'admin', repoId: null });
    bench.service.approve(bobSession, role);
    expect(() => bench.service.approve(bobSession, member)).toThrow(code('ACCESS_REQUEST_STALE'));
    expect(bench.service.account(carol).roles).toEqual([]);
  });

  it('un mot de passe ou une adresse changés après la demande la périment', async () => {
    const byPassword = bench.request(aliceSession, addToAdmins(carol));
    await bench.service.setPassword(aliceSession, carol, testPassword());
    expect(() => bench.service.approve(bobSession, byPassword)).toThrow(code('ACCESS_REQUEST_STALE'));
    const dave = await bench.established('dave');
    const byEmail = bench.request(aliceSession, addToAdmins(dave));
    bench.service.updateProfile(aliceSession, dave, { email: 'autre@example.org' });
    expect(() => bench.service.approve(bobSession, byEmail)).toThrow(code('ACCESS_REQUEST_STALE'));
  });

  it('la réactivation d un admin attend une approbation, celle d un lecteur non', () => {
    bench.service.disableAccount(aliceSession, bob);
    const id = bench.request(aliceSession, { kind: 'account.enable', accountId: bob });
    expect(bench.service.account(bob).disabled).toBe(true);
    expect(bench.requestState(id)).toBe('pending');
    bench.service.disableAccount(aliceSession, carol);
    expect(bench.service.submit(aliceSession, { kind: 'account.enable', accountId: carol }).status).toBe('applied');
  });

  it("ni le mot de passe ni l'adresse d'un autre admin ne se changent, même désactivé", async () => {
    const attempt = () => bench.service.setPassword(aliceSession, bob, testPassword());
    await expect(attempt()).rejects.toThrow(code('ACCOUNT_PRIVILEGED'));
    expect(() => bench.service.updateProfile(aliceSession, bob, { email: 'a@example.org' })).toThrow(
      code('ACCOUNT_PRIVILEGED'),
    );
    bench.service.disableAccount(aliceSession, bob);
    await expect(attempt()).rejects.toThrow(code('ACCOUNT_PRIVILEGED'));
  });

  it("une demande d'un admin désactivé ou rétrogradé depuis ne s'applique plus", () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.service.disableAccount(bobSession, alice);
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_CLOSED'));
    expect(bench.requestState(id)).toBe('stale');
  });

  it('désactiver le second admin après coup ne transforme pas une demande en application différée', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.clock.advance(2 * DAY_MS);
    bench.service.disableAccount(bench.session(alice), bob);
    bench.service.settle();
    expect(bench.requestState(id)).toBe('pending');
    expect(bench.isMember(bench.groupId(ADMINS), carol)).toBe(false);
  });
});

describe('vie de la demande', () => {
  it('se périme au bout de sept jours', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.clock.advance(7 * DAY_MS);
    expect(() => bench.service.approve(bench.session(bob), id)).toThrow(code('ACCESS_REQUEST_EXPIRED'));
    expect(bench.service.settle()).toBe(1);
    expect(bench.requestState(id)).toBe('expired');
  });

  it('ne se dédouble pas, se rejette par un autre, se retire par son auteur', () => {
    const first = bench.request(aliceSession, addToAdmins(carol));
    expect(() => bench.service.submit(bobSession, addToAdmins(carol))).toThrow(code('ACCESS_REQUEST_EXISTS'));
    expect(() => bench.service.reject(aliceSession, first, 'non')).toThrow(code('ACCESS_FOUR_EYES'));
    bench.service.reject(bobSession, first, 'non justifié');
    expect(() => bench.service.approve(bobSession, first)).toThrow(code('ACCESS_REQUEST_CLOSED'));
    const second = bench.request(aliceSession, addToAdmins(carol));
    expect(() => bench.service.cancel(bobSession, second)).toThrow(code('ACCESS_DENIED'));
    bench.service.cancel(aliceSession, second);
    expect(bench.requestState(second)).toBe('cancelled');
  });

  it('chaque étape est auditée, avec la demande qui a permis le changement', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.service.approve(bobSession, id);
    const trace = bench.audit().filter((entry) => JSON.stringify(entry).includes(id));
    expect(trace.map(({ action, actor }) => ({ action, actor }))).toEqual([
      { action: 'access.request', actor: alice },
      { action: 'group.member_add', actor: bob },
      { action: 'access.approve', actor: bob },
    ]);
  });
});

describe('un seul administrateur', () => {
  // Par l'hôte : depuis l'application, bob compterait encore (SEC-18-host-control.test.ts).
  beforeEach(() => bench.service.disableAccount(HOST, bob));

  it('attend 24 heures, puis la demande s applique sans décideur et reste tracée', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.clock.advance(DAY_MS - 1);
    expect(bench.service.settle()).toBe(0);
    expect(bench.isMember(bench.groupId(ADMINS), carol)).toBe(false);
    bench.clock.advance(1);
    expect(bench.service.settle()).toBe(1);
    expect(bench.isMember(bench.groupId(ADMINS), carol)).toBe(true);
    expect(bench.audit().at(-1)).toMatchObject({ action: 'access.apply_delayed', actor: 'system', target: id });
  });

  it('le signale en permanence : état interrogeable et journal', () => {
    expect(bench.service.listRequests('pending').soleAdministrator).toBe(true);
    bench.request(aliceSession, addToAdmins(carol));
    expect(bench.logs.lines).toContainEqual(
      expect.objectContaining({ event: 'access.request_delayed', level: 'warn' }),
    );
  });

  it('ne peut pas s approuver pour aller plus vite', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.clock.advance(DAY_MS);
    expect(() => bench.service.approve(bench.session(alice), id)).toThrow(code('ACCESS_FOUR_EYES'));
  });

  it("revérifie l'état à l'échéance, et s'arrête si un second admin est apparu", async () => {
    const changed = bench.request(aliceSession, addToAdmins(carol));
    bench.service.updateProfile(aliceSession, carol, { email: 'autre@example.org' });
    bench.clock.advance(DAY_MS);
    bench.service.settle();
    expect(bench.requestState(changed)).toBe('stale');

    const id = bench.request(bench.session(alice), addToAdmins(await bench.established('dave')));
    bench.service.submit(HOST, { kind: 'account.enable', accountId: bob });
    bench.clock.advance(DAY_MS);
    bench.service.settle();
    expect(bench.requestState(id)).toBe('stale');
    expect(bench.isMember(bench.groupId(ADMINS), carol)).toBe(false);
  });
});
