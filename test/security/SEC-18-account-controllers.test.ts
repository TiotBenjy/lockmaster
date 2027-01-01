import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mayDecideFor } from '#auth/decision-independence.js';
import { setHolderPassword } from '#auth/holder-password.js';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { tx } from '#db/tx.js';
import { HOST, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-18 : un admin qui a créé un compte, posé son mot de passe ou changé son adresse n'approuve jamais l'élévation de
// ce compte et ne décide jamais de ses dépôts, quoi que fasse ensuite le titulaire. Seul l'hôte lève ce contrôle.

const code = (value: string) => expect.objectContaining({ code: value });
const CONTROLLER = expect.objectContaining({ code: 'ACCESS_APPROVER_CONTROLLER' });

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;
let aliceSession: IdentityCaller;
let bobSession: IdentityCaller;

beforeEach(async () => {
  bench = new IdentityBench('sec-18-controleurs');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  aliceSession = bench.session(alice);
  bobSession = bench.session(bob);
});
afterEach(() => bench.close());

const addToAdmins = (accountId: string) => ({ kind: 'member.add', groupId: bench.adminGroup(), accountId }) as const;
const enable = (accountId: string) => ({ kind: 'account.enable', accountId }) as const;
const decision = (deciderId: string, authorId: string) => mayDecideFor(bench.db, { deciderId, authorId }, bench.now());

async function holderChangesPassword(accountId: string, proof: 'current_password' | 'reset_link' = 'current_password') {
  const passwordHash = await bench.passwords.hash(testPassword());
  const administration = { recorder: bench.recorder, clock: bench.clock, ip: null };
  tx(bench.db, (t) => setHolderPassword(t, administration, { accountId, passwordHash, proof }));
}

/** Les trois façons, pour alice, de pouvoir ouvrir un compte à la place de son titulaire. */
const takeovers: [string, () => Promise<string>][] = [
  [
    'création',
    async () => {
      const input = { username: 'marie', displayName: '', email: '', password: testPassword() };
      return (await bench.service.createAccount(aliceSession, input)).id;
    },
  ],
  [
    'mot de passe',
    async () => {
      await bench.service.setPassword(aliceSession, carol, testPassword());
      return carol;
    },
  ],
  [
    'adresse',
    async () => {
      bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
      return carol;
    },
  ],
];

describe.each(takeovers)('compte tenu par alice (%s)', (_label, takeOver) => {
  it('le titulaire le rend demandable, sans qu alice puisse approuver ; bob le peut', async () => {
    const accountId = await takeOver();
    expect(() => bench.service.submit(bobSession, addToAdmins(accountId))).toThrow(code('ACCOUNT_PASSWORD_KNOWN'));
    await holderChangesPassword(accountId);

    const byBob = bench.request(bobSession, addToAdmins(accountId));
    expect(() => bench.service.approve(aliceSession, byBob)).toThrow(CONTROLLER);
    expect(bench.requestState(byBob)).toBe('pending');
    bench.service.cancel(bobSession, byBob);

    bench.service.approve(bobSession, bench.request(aliceSession, addToAdmins(accountId)));
    expect(bench.isMember(bench.adminGroup(), accountId)).toBe(true);
  });

  it('alice ne décide jamais de ses dépôts, même après le titulaire ou un autre admin', async () => {
    const accountId = await takeOver();
    await holderChangesPassword(accountId);
    await holderChangesPassword(accountId, 'reset_link');
    expect(decision(alice, accountId)).toBe('author_controlled');
    expect(decision(bob, accountId)).toBe('allowed');
    await bench.service.setPassword(bobSession, accountId, testPassword());
    bench.service.updateProfile(bobSession, accountId, { email: 'bob@example.org' });
    expect([decision(alice, accountId), decision(bob, accountId)]).toEqual(['author_controlled', 'author_controlled']);
  });

  it('un nouveau mot de passe posé par l hôte rend le compte demandable, mais ne lève pas le contrôle', async () => {
    const accountId = await takeOver();
    await bench.service.setPassword(HOST, accountId, testPassword());
    const id = bench.request(bobSession, addToAdmins(accountId));
    expect(() => bench.service.approve(aliceSession, id)).toThrow(CONTROLLER);
  });

  it('l hôte lève le contrôle, par un geste audité', async () => {
    const accountId = await takeOver();
    const lifted = bench.service.releaseAccount(HOST, accountId);
    expect(lifted.map(({ adminId }) => adminId)).toEqual([alice]);
    expect(decision(alice, accountId)).toBe('allowed');
    bench.service.approve(aliceSession, bench.request(bobSession, addToAdmins(accountId)));
    expect(bench.auditActions()).toContain('account.release');
    expect(() => bench.service.releaseAccount(HOST, accountId)).toThrow(code('ACCOUNT_NOT_CONTROLLED'));
  });

  it('un contrôle repris après la levée compte de nouveau', async () => {
    const accountId = await takeOver();
    bench.service.releaseAccount(HOST, accountId);
    bench.service.updateProfile(aliceSession, accountId, { email: 'encore@example.org' });
    expect(decision(alice, accountId)).toBe('author_controlled');
    expect(() => bench.service.submit(bobSession, addToAdmins(accountId))).toThrow(code('ACCOUNT_PASSWORD_KNOWN'));
  });
});

it('ni une session ni un jeton ne lèvent un contrôle', () => {
  bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
  for (const caller of [aliceSession, bobSession, bench.token(bob)]) {
    expect(() => bench.service.releaseAccount(caller, carol)).toThrow(code('ACCESS_DENIED'));
  }
  expect(decision(alice, carol)).toBe('author_controlled');
});

it('une levée pendant qu une demande attend la périme', async () => {
  bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
  await holderChangesPassword(carol);
  const id = bench.request(aliceSession, addToAdmins(carol));
  bench.service.releaseAccount(HOST, carol);
  expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
});

describe('rôle lié à un groupe', () => {
  const groupOf = (...accountIds: string[]) => {
    const groupId = bench.service.createGroup(aliceSession, { name: 'equipe', description: '' }).id;
    for (const accountId of accountIds) bench.service.submit(aliceSession, { kind: 'member.add', groupId, accountId });
    return { kind: 'role.add', group: { kind: 'local', id: groupId }, role: 'maintainer', repoId: null } as const;
  };

  it('un seul membre tenu par l approbateur suffit à l écarter ; la réponse le nomme', async () => {
    const dave = await bench.established('dave');
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    await holderChangesPassword(carol);
    const id = bench.request(bobSession, groupOf(dave, carol));
    expect(() => bench.service.approve(aliceSession, id)).toThrow(expect.objectContaining({ accounts: ['carol'] }));
  });

  it('le refus d élévation nomme tous les comptes qui bloquent, et eux seuls', async () => {
    const dave = await bench.established('dave');
    const erin = await bench.established('erin');
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    await bench.service.setPassword(bobSession, erin, testPassword());
    const expected = { code: 'ACCOUNT_PASSWORD_KNOWN', accounts: ['carol', 'erin'] };
    expect(() => bench.service.submit(aliceSession, groupOf(dave, erin, carol))).toThrow(
      expect.objectContaining({ ...expected, message: expect.stringContaining('carol, erin') }),
    );
  });
});

describe('réactivation', () => {
  /** marie, créée par alice, devenue admin avec l'accord de bob. */
  async function promotedMarie(): Promise<string> {
    const input = { username: 'marie', displayName: '', email: '', password: testPassword() };
    const { id } = await bench.service.createAccount(aliceSession, input);
    await holderChangesPassword(id);
    bench.service.approve(bobSession, bench.request(aliceSession, addToAdmins(id)));
    return id;
  }

  it('d un admin : celui qui a créé le compte ne l approuve pas', async () => {
    const marie = await promotedMarie();
    bench.service.disableAccount(bobSession, marie);
    const id = bench.request(bobSession, enable(marie));
    expect(() => bench.service.approve(aliceSession, id)).toThrow(CONTROLLER);
    bench.service.cancel(bobSession, id);
    bench.service.approve(bobSession, bench.request(aliceSession, enable(marie)));
    expect(bench.service.account(marie).disabled).toBe(false);
  });

  it('d un admin encore tenu : refusée, compte nommé, même à celui qui ne le tient pas', () => {
    bench.service.disableAccount(aliceSession, bob);
    bench.db
      .prepare("INSERT INTO account_controller (account_id, admin_id, reason, at) VALUES (?, ?, 'email', 0)")
      .run(bob, alice);
    const refused = expect.objectContaining({ code: 'ACCOUNT_PASSWORD_KNOWN', accounts: ['bob'] });
    expect(() => bench.service.submit(aliceSession, enable(bob))).toThrow(refused);
  });

  it('d un compte ordinaire : immédiate, sans effacer qui le tient', () => {
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    bench.service.disableAccount(aliceSession, carol);
    expect(bench.service.submit(aliceSession, enable(carol))).toEqual({ status: 'applied' });
    expect(decision(alice, carol)).toBe('author_controlled');
    expect(() => bench.service.submit(bobSession, addToAdmins(carol))).toThrow(code('ACCOUNT_PASSWORD_KNOWN'));
  });
});

describe('adresse', () => {
  it('changée après le titulaire, elle bloque de nouveau ; remise à sa valeur, aussi', async () => {
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    await holderChangesPassword(carol);
    bench.service.updateProfile(bobSession, carol, { email: 'bob@example.org' });
    bench.service.updateProfile(bobSession, carol, { email: 'alice@example.org' });
    expect(() => bench.service.submit(aliceSession, addToAdmins(carol))).toThrow(code('ACCOUNT_PASSWORD_KNOWN'));
  });

  it('changée puis remise pendant qu une demande attend, elle la périme', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    bench.service.updateProfile(aliceSession, carol, { email: '' });
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
  });

  it('un autre champ du profil ne donne aucun contrôle', () => {
    bench.service.updateProfile(aliceSession, carol, { displayName: 'Carol' });
    expect(decision(alice, carol)).toBe('allowed');
  });
});

describe('plafond de 200 bénéficiaires', () => {
  let groupId: string;
  beforeEach(() => {
    groupId = bench.service.createGroup(aliceSession, { name: 'grand', description: '' }).id;
  });

  function addMembers(from: number, to: number): void {
    const account = bench.db.prepare(
      "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES (?, ?, 'x', 'local', 0)",
    );
    const member = bench.db.prepare("INSERT INTO local_group_member VALUES (?, ?, 'system', 0)");
    for (let index = from; index <= to; index += 1) {
      const id = `membre-${String(index).padStart(3, '0')}`;
      account.run(id, id);
      member.run(groupId, id);
    }
  }
  const grantRole = () =>
    ({ kind: 'role.add', group: { kind: 'local', id: groupId }, role: 'maintainer', repoId: null }) as const;
  const pendingSummary = () => bench.service.listRequests('pending').items[0]?.summary;

  it('accorder : 200 comptes au plus, tous montrés', () => {
    addMembers(1, 200);
    const id = bench.request(aliceSession, grantRole());
    expect(pendingSummary()).toMatchObject({ memberCount: 200, membersTruncated: false });
    expect(pendingSummary()?.members).toHaveLength(200);
    bench.service.cancel(aliceSession, id);
    addMembers(201, 201);
    expect(() => bench.service.submit(aliceSession, grantRole())).toThrow(code('ACCESS_TOO_MANY_MEMBERS'));
  });

  it.each(['role.remove', 'group.delete'] as const)('%s : possible au-delà, avec le nombre exact', (kind) => {
    addMembers(1, 1);
    bench.service.approve(bobSession, bench.request(aliceSession, grantRole()));
    addMembers(2, 203);
    const bindingId = bench.service.group(groupId).roles[0]?.id ?? '';
    const change = kind === 'role.remove' ? { kind, bindingId } : { kind, groupId };
    const id = bench.request(aliceSession, change);
    expect(pendingSummary()).toMatchObject({ memberCount: 203, membersTruncated: true });
    expect(pendingSummary()?.members).toHaveLength(200);
    bench.service.approve(bobSession, id);
    expect(bench.requestState(id)).toBe('applied');
  });

  it('un membre hors de la liste montrée entre quand même dans l empreinte', () => {
    addMembers(1, 1);
    bench.service.approve(bobSession, bench.request(aliceSession, grantRole()));
    addMembers(2, 203);
    const id = bench.request(aliceSession, { kind: 'group.delete', groupId });
    bench.db.prepare('DELETE FROM local_group_member WHERE account_id = ?').run('membre-203');
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
  });
});
