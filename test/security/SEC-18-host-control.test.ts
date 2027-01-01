import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { setHolderPassword } from '#auth/holder-password.js';
import type { IdentityCaller } from '#auth/identity/identity.types.js';
import { tx } from '#db/tx.js';
import { DAY_MS, HOST, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// SEC-18 : désactiver l'autre admin depuis l'application n'ouvre pas l'application différée, et l'hôte peut toujours
// arrêter un admin compromis, même le dernier : plus d'accès, et plus aucune demande qui s'applique après coup.

const code = (value: string) => expect.objectContaining({ code: value });

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;
let aliceSession: IdentityCaller;

beforeEach(async () => {
  bench = new IdentityBench('sec-18-hote');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  aliceSession = bench.session(alice);
});
afterEach(() => bench.close());

const addToAdmins = (accountId: string) => ({ kind: 'member.add', groupId: bench.adminGroup(), accountId }) as const;
const modeOf = (id: string) => bench.service.listRequests('pending').items.find((item) => item.id === id)?.mode;

async function afterTheDelay(): Promise<void> {
  bench.clock.advance(2 * DAY_MS);
  bench.service.settle();
}

describe('admin désactivé depuis l application', () => {
  it('compte encore : la demande attend une approbation et ne s applique jamais seule', async () => {
    bench.service.disableAccount(aliceSession, bob);
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(modeOf(id)).toBe('approval');
    expect(bench.service.listRequests('pending').soleAdministrator).toBe(false);
    await afterTheDelay();
    expect(bench.requestState(id)).toBe('pending');
    expect(bench.isMember(bench.adminGroup(), carol)).toBe(false);
  });

  it('vaut aussi pour un admin d annuaire', async () => {
    bench.moveToDirectory(bob);
    bench.service.disableAccount(aliceSession, bob);
    expect(modeOf(bench.request(aliceSession, addToAdmins(carol)))).toBe('approval');
  });

  it('une demande différée en cours est close si un autre admin désactivé reparaît dans le compte', async () => {
    bench.service.disableAccount(HOST, bob);
    const id = bench.request(aliceSession, addToAdmins(carol));
    bench.service.submit(HOST, { kind: 'account.enable', accountId: bob });
    bench.service.disableAccount(aliceSession, bob);
    await afterTheDelay();
    expect(bench.requestState(id)).toBe('stale');
  });

  it.each(['désactivation', 'confirmation'])('la CLI l en retire : %s', (how) => {
    if (how === 'confirmation') bench.service.disableAccount(aliceSession, bob);
    bench.service.disableAccount(HOST, bob);
    expect(bench.audit().at(-1)).toMatchObject({ action: 'account.disable', actor: 'cli:root', target: bob });
    expect(bench.service.listRequests('pending').soleAdministrator).toBe(true);
    expect(modeOf(bench.request(aliceSession, addToAdmins(carol)))).toBe('delay');
    expect(() => bench.service.disableAccount(HOST, bob)).toThrow(code('ACCOUNT_DISABLED'));
  });

  it('ni une session ni un jeton ne confirment', () => {
    bench.service.disableAccount(aliceSession, bob);
    expect(() => bench.service.disableAccount(aliceSession, bob)).toThrow(code('ACCOUNT_DISABLED'));
    expect(() => bench.service.disableAccount(bench.token(alice), bob)).toThrow(code('ACCOUNT_DISABLED'));
    expect(bench.service.listRequests('pending').soleAdministrator).toBe(false);
  });
});

describe('demandes du demandeur écarté', () => {
  const holderPassword = async () => {
    const passwordHash = await bench.passwords.hash(testPassword());
    const administration = { recorder: bench.recorder, clock: bench.clock, ip: null };
    tx(bench.db, (t) =>
      setHolderPassword(t, administration, { accountId: alice, passwordHash, proof: 'current_password' }),
    );
  };
  const loseAdmin = async () => {
    const change = { kind: 'member.remove', groupId: bench.adminGroup(), accountId: alice } as const;
    bench.service.approve(aliceSession, bench.request(bench.session(bob), change));
  };

  it.each([
    ['nouveau mot de passe posé par l hôte', () => bench.service.setPassword(HOST, alice, testPassword())],
    ['nouveau mot de passe choisi par le titulaire', holderPassword],
    ['désactivation', async () => bench.service.disableAccount(bench.session(bob), alice)],
    ['perte du rôle admin', loseAdmin],
  ])('closes dans la même transaction : %s', async (_label, action) => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    const other = bench.request(bench.session(bob), { kind: 'group.delete', groupId: bench.adminGroup() });
    await action();
    expect(bench.requestState(id)).toBe('stale');
    expect(bench.requestState(other)).toBe('pending');
    expect(bench.audit()).toContainEqual(expect.objectContaining({ action: 'access.stale', target: id }));
    expect(() => bench.service.approve(bench.session(bob), id)).toThrow(code('ACCESS_REQUEST_CLOSED'));
  });

  it('rien n est clos si le changement échoue', () => {
    const id = bench.request(aliceSession, addToAdmins(carol));
    const service = bench.serviceWithBrokenAudit('account.disable');
    expect(() => service.disableAccount(bench.session(bob), alice)).toThrow('audit indisponible');
    expect(bench.requestState(id)).toBe('pending');
  });

  it('un demandeur qui perd admin par sa propre demande : elle est appliquée, ses autres demandes closes', () => {
    const other = bench.request(aliceSession, addToAdmins(carol));
    const own = { kind: 'member.remove', groupId: bench.adminGroup(), accountId: alice } as const;
    const id = bench.request(aliceSession, own);
    bench.service.approve(bench.session(bob), id);
    expect(bench.requestState(id)).toBe('applied');
    expect(bench.requestState(other)).toBe('stale');
  });
});

describe('l hôte arrête un admin compromis', () => {
  it('dernier admin : user passwd coupe sessions, jetons et demandes ; rien ne s applique ensuite', async () => {
    bench.service.disableAccount(HOST, bob);
    const token = bench.token(alice);
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(modeOf(id)).toBe('delay');
    expect(() => bench.service.disableAccount(HOST, alice)).toThrow(code('LAST_ADMIN'));

    const password = testPassword();
    await bench.service.setPassword(HOST, alice, password);
    expect(bench.requestState(id)).toBe('stale');
    expect(() => bench.service.submit(aliceSession, addToAdmins(carol))).toThrow(code('SESSION_REQUIRED'));
    expect(() => bench.service.disableAccount(token, carol)).toThrow(code('ACCESS_DENIED'));
    await afterTheDelay();
    expect(bench.service.account(carol).roles).toEqual([]);
    expect(await bench.login('alice', testPassword())).toMatchObject({ accepted: false });
    expect(await bench.login('alice', password)).toMatchObject({ accepted: true });
  });

  it('dernier admin actif, l autre désactivé par lui : user enable puis user disable', () => {
    bench.service.disableAccount(aliceSession, bob);
    const id = bench.request(aliceSession, addToAdmins(carol));
    expect(bench.service.submit(HOST, { kind: 'account.enable', accountId: bob })).toEqual({ status: 'applied' });
    expect(bench.audit().at(-1)).toMatchObject({ action: 'account.enable', actor: 'cli:root', target: bob });
    expect(bench.elevatedAt(bob)).toBe(bench.now());
    bench.service.disableAccount(HOST, alice);
    expect(bench.requestState(id)).toBe('stale');
    expect(bench.service.account(alice).disabled).toBe(true);
  });

  it('la CLI ne donne toujours aucun rôle privilégié', () => {
    expect(() => bench.service.submit(HOST, addToAdmins(carol))).toThrow(code('SESSION_REQUIRED'));
  });
});
