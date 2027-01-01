import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setHolderPassword } from '#auth/holder-password.js';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { tx } from '#db/tx.js';
import { DAY_MS, HOST, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-18 : un admin ne se fabrique pas une seconde identité. Un compte dont il connaît le mot de passe, ou dont il
// a choisi l'adresse, n'entre dans aucun rôle qui décide (admin, maintainer, secours) tant que son titulaire n'a pas
// posé lui-même son mot de passe ; l'approbateur lit aussi qui a créé chaque bénéficiaire.

const KNOWN = expect.objectContaining({ code: 'ACCOUNT_PASSWORD_KNOWN' });
const code = (value: string) => expect.objectContaining({ code: value });

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;
let aliceSession: IdentityCaller;
let bobSession: IdentityCaller;

beforeEach(async () => {
  bench = new IdentityBench('sec-18-mot-de-passe');
  bench.addRepository('R1', 'debian');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  aliceSession = bench.session(alice);
  bobSession = bench.session(bob);
});
afterEach(() => bench.close());

const newAccount = async (caller: IdentityCaller = aliceSession, username = 'marie') => {
  const input = { username, displayName: 'Marie', email: 'marie@example.org', password: testPassword() };
  return (await bench.service.createAccount(caller, input)).id;
};
const addToAdmins = (accountId: string) => ({ kind: 'member.add', groupId: bench.adminGroup(), accountId }) as const;
const plainGroup = (name = 'equipe') => bench.service.createGroup(aliceSession, { name, description: '' }).id;

async function changeOwnPassword(accountId: string, proof: 'current_password' | 'reset_link'): Promise<void> {
  const passwordHash = await bench.passwords.hash(testPassword());
  const administration = { recorder: bench.recorder, clock: bench.clock, ip: null };
  tx(bench.db, (t) => setHolderPassword(t, administration, { accountId, passwordHash, proof }));
}

describe('à la demande', () => {
  it('refuse un compte créé par un admin, quel que soit le demandeur', async () => {
    const marie = await newAccount();
    expect(() => bench.service.submit(aliceSession, addToAdmins(marie))).toThrow(KNOWN);
    expect(() => bench.service.submit(bobSession, addToAdmins(marie))).toThrow(KNOWN);
  });

  it('refuse un compte dont un admin a changé le mot de passe ou l adresse', async () => {
    await bench.service.setPassword(aliceSession, carol, testPassword());
    expect(() => bench.service.submit(aliceSession, addToAdmins(carol))).toThrow(KNOWN);
    const dave = await bench.established('dave');
    bench.service.updateProfile(aliceSession, dave, { displayName: 'Dave' });
    bench.request(aliceSession, addToAdmins(dave));
    bench.service.updateProfile(aliceSession, dave, { email: 'autre@example.org' });
    expect(() => bench.service.submit(bobSession, addToAdmins(dave))).toThrow(KNOWN);
  });

  it.each([
    ['admin', null],
    ['maintainer', null],
    ['maintainer', 'R1'],
  ] as const)(
    'refuse de lier %s (dépôt %s) à un groupe qui contient un tel compte, même désactivé',
    async (role, repoId) => {
      const marie = await newAccount();
      const groupId = plainGroup();
      bench.service.submit(aliceSession, { kind: 'member.add', groupId, accountId: carol });
      bench.service.submit(aliceSession, { kind: 'member.add', groupId, accountId: marie });
      bench.service.disableAccount(aliceSession, marie);
      const change = { kind: 'role.add', group: { kind: 'local', id: groupId }, role, repoId } as const;
      expect(() => bench.service.submit(aliceSession, change)).toThrow(KNOWN);
    },
  );

  it('refuse l entrée dans un groupe de secours, même privé de son rôle', async () => {
    bench.grant(bob, 'admin', null, true);
    const groupId = bench.groupId('groupe-admin-global-secours');
    bench.db.prepare('DELETE FROM group_role WHERE local_group_id = ?').run(groupId);
    const marie = await newAccount();
    const change = { kind: 'member.add', groupId, accountId: marie } as const;
    expect(() => bench.service.submit(aliceSession, change)).toThrow(KNOWN);
  });

  it('laisse un tel compte recevoir un rôle sans pouvoir de décision', async () => {
    const groupId = plainGroup();
    bench.service.submit(aliceSession, { kind: 'member.add', groupId, accountId: await newAccount() });
    const change = { kind: 'role.add', group: { kind: 'local', id: groupId }, role: 'uploader', repoId: null } as const;
    expect(bench.service.submit(aliceSession, change)).toEqual({ status: 'applied' });
  });
});

describe('à l application', () => {
  const markKnown = (accountId: string) =>
    bench.db.prepare('UPDATE account SET password_set_by = ? WHERE id = ?').run(alice, accountId);

  it('périme une demande approuvée après coup, et une demande différée', async () => {
    const approved = bench.request(aliceSession, addToAdmins(carol));
    markKnown(carol);
    expect(() => bench.service.approve(bobSession, approved)).toThrow(code('ACCESS_REQUEST_STALE'));

    const dave = await bench.established('dave');
    bench.service.disableAccount(HOST, bob);
    const delayed = bench.request(aliceSession, addToAdmins(dave));
    markKnown(dave);
    bench.clock.advance(DAY_MS);
    bench.service.settle();
    expect(bench.requestState(delayed)).toBe('stale');
    expect(bench.isMember(bench.adminGroup(), dave)).toBe(false);
  });

  it('un second facteur inscrit, retiré ou remplacé entre-temps périme la demande', () => {
    const attempts = [
      "UPDATE account SET totp_enabled = 1, totp_secret_enc = x'01' WHERE id = ?",
      "UPDATE account SET totp_secret_enc = x'02' WHERE id = ?",
      'UPDATE account SET totp_enabled = 0, totp_secret_enc = NULL WHERE id = ?',
    ];
    for (const sql of attempts) {
      const id = bench.request(aliceSession, addToAdmins(carol));
      bench.db.prepare(sql).run(carol);
      expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
    }
  });
});

describe('mot de passe posé par le titulaire ou par l hôte', () => {
  it('le titulaire, avec son mot de passe courant, lève le refus', async () => {
    const marie = await newAccount();
    await changeOwnPassword(marie, 'current_password');
    expect(bench.service.submit(aliceSession, addToAdmins(marie)).status).toBe('pending');
  });

  it('un lien de réinitialisation ne le lève pas : il part vers une adresse choisie par l admin', async () => {
    bench.service.updateProfile(aliceSession, carol, { email: 'alice@example.org' });
    await changeOwnPassword(carol, 'reset_link');
    expect(() => bench.service.submit(aliceSession, addToAdmins(carol))).toThrow(KNOWN);
  });

  it('une reconnexion qui recalcule l empreinte ne le lève pas', async () => {
    const password = testPassword();
    await bench.service.setPassword(aliceSession, carol, password);
    expect(await bench.login('carol', password, 2 ** 11)).toMatchObject({ accepted: true });
    expect(() => bench.service.submit(aliceSession, addToAdmins(carol))).toThrow(KNOWN);
  });

  it('l hôte est de confiance : compte créé ou mot de passe posé par la CLI', async () => {
    const byHost = await newAccount(HOST, 'paul');
    expect(bench.service.submit(aliceSession, addToAdmins(byHost)).status).toBe('pending');
    const marie = await newAccount();
    await bench.service.setPassword(HOST, marie, testPassword());
    expect(bench.service.submit(aliceSession, addToAdmins(marie)).status).toBe('pending');
  });
});

describe('ce que lit l approbateur', () => {
  it('adresse, date, créateur et second facteur de chaque bénéficiaire', async () => {
    const marie = await newAccount();
    const paul = await newAccount(HOST, 'paul');
    await changeOwnPassword(marie, 'current_password');
    const groupId = plainGroup();
    for (const accountId of [carol, marie, paul])
      bench.service.submit(aliceSession, { kind: 'member.add', groupId, accountId });
    bench.request(aliceSession, {
      kind: 'role.add',
      group: { kind: 'local', id: groupId },
      role: 'admin',
      repoId: null,
    });
    const described = { email: 'marie@example.org', createdAt: bench.now(), totpEnabled: false, disabled: false };
    expect(bench.service.listRequests('pending').items[0]?.summary.members).toEqual([
      expect.objectContaining({ username: 'carol', createdBy: null }),
      { ...described, accountId: marie, username: 'marie', createdBy: 'alice' },
      { ...described, accountId: paul, username: 'paul', createdBy: 'cli:root' },
    ]);
  });

  it('les mêmes précisions pour un compte à réactiver', () => {
    bench.service.disableAccount(aliceSession, bob);
    bench.request(aliceSession, { kind: 'account.enable', accountId: bob });
    const [request] = bench.service.listRequests('pending').items;
    expect(request?.summary.account).toMatchObject({ username: 'bob', email: '', createdBy: null, totpEnabled: false });
  });

  it('au-delà de 200 bénéficiaires, la demande est refusée : rien n est coupé en silence', () => {
    const groupId = plainGroup();
    const addMembers = (from: number, to: number) => {
      for (let index = from; index <= to; index += 1) {
        const id = `membre-${String(index).padStart(3, '0')}`;
        bench.db
          .prepare(
            "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES (?, ?, 'x', 'local', 0)",
          )
          .run(id, id);
        bench.db.prepare("INSERT INTO local_group_member VALUES (?, ?, 'system', 0)").run(groupId, id);
      }
    };
    const change = {
      kind: 'role.add',
      group: { kind: 'local', id: groupId },
      role: 'maintainer',
      repoId: null,
    } as const;
    addMembers(1, 200);
    const id = bench.request(aliceSession, change);
    expect(bench.service.listRequests('pending').items[0]?.summary.members).toHaveLength(200);
    bench.service.cancel(aliceSession, id);
    addMembers(201, 201);
    expect(() => bench.service.submit(aliceSession, change)).toThrow(code('ACCESS_TOO_MANY_MEMBERS'));
  });

  it('un groupe d annuaire qui dépasse le plafond avant l approbation périme la demande', () => {
    bench.addDirectoryGroup('D1', 'Développeurs', carol);
    const group = { kind: 'directory', id: 'D1' } as const;
    const id = bench.request(aliceSession, { kind: 'role.add', group, role: 'maintainer', repoId: 'R1' });
    for (let index = 1; index <= 200; index += 1) {
      const member = `annuaire-${index}`;
      bench.db
        .prepare(
          "INSERT INTO account (id, username, password_hash, auth_source, created_at) VALUES (?, ?, 'x', 'local', 0)",
        )
        .run(member, member);
      bench.db.prepare("INSERT INTO account_directory_group VALUES (?, 'D1', 0)").run(member);
    }
    expect(() => bench.service.approve(bobSession, id)).toThrow(code('ACCESS_REQUEST_STALE'));
  });
});
