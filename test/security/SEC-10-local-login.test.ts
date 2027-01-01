import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { TestAccount } from '#test/helpers/auth-bench.js';
import { LoginBench, MAX_FAILURES } from '#test/helpers/login-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// Connexion locale face à un attaquant (SEC-10, ADR-0010 §4, invariants 6 et 9). Report de M2 : l'audit refuse
// un texte invisible ou en forme de secret ; un identifiant hostile ne doit pas, par ce refus, annuler le compteur
// de verrouillage ni la trace de l'échec.

const HOSTILE_IDENTIFIERS = [
  'ali\u2028ce',
  'nul\u0000octet',
  'lkm_identifiant',
  'password',
  'otpauth://totp/x',
  '-----BEGIN PRIVATE KEY-----',
  '\ud800isolé',
  'x'.repeat(256),
];

let bench: LoginBench;
beforeEach(() => {
  bench = new LoginBench('sec-10-login');
});
afterEach(() => bench.close());

const fail = (username: string, patch = {}) =>
  bench.localLogin().login(bench.attempt({ username, password: testPassword() }, patch));

describe('identifiant hostile', () => {
  it.each(HOSTILE_IDENTIFIERS)('compte existant %j : compteur incrémenté et échec audité', async (username) => {
    const { id } = await bench.addAccount(username);
    // Relu de la base : SQLite remplace un demi-caractère isolé, le compte porte alors un autre nom.
    const stored = bench.db.prepare('SELECT username FROM account').get() as { username: string };
    expect(await fail(stored.username)).toEqual({ accepted: false });
    expect(bench.account(id).failed_logins).toBe(1);
    expect(bench.audit()).toMatchObject([{ action: 'login.failure', target: id, details: { reason: 'bad_password' } }]);
  });

  it.each(HOSTILE_IDENTIFIERS)('compte inconnu %j : échec audité, sans le texte reçu', async (username) => {
    expect(await fail(username)).toEqual({ accepted: false });
    const [record] = bench.audit();
    expect(record).toMatchObject({ action: 'login.failure', target: null, details: { reason: 'unknown_account' } });
    expect(JSON.stringify(record)).not.toContain(JSON.stringify(username).slice(1, -1));
  });

  it('une adresse illisible (proxy mal réglé) ou à zone ne fait pas perdre la trace', async () => {
    const { id } = await bench.addAccount('alice');
    await fail('alice', { ip: 'inconnu\u2028' });
    await fail('alice', { ip: 'fe80::1%eth0' });
    expect(bench.account(id).failed_logins).toBe(2);
    expect(bench.audit().map((record) => record.ip)).toEqual([null, 'fe80::1']);
  });
});

describe('rien de saisi ne sort de la connexion', () => {
  it("un mot de passe tapé à la place de l'identifiant n'apparaît ni dans l'audit ni dans les journaux", async () => {
    const typed = testPassword();
    await bench.localLogin().login(bench.attempt({ username: typed, password: typed }));
    expect(JSON.stringify(bench.audit())).not.toContain(typed);
    expect(bench.logs.text()).toContain('auth.login_failed');
    expect(bench.logs.text()).not.toContain(typed);
  });

  it('le même identifiant inconnu se reconnaît d un essai à l autre', async () => {
    await fail('personne');
    await fail('personne');
    await fail('autre');
    const [first, second, third] = bench.audit().map((record) => record.details['identifier']);
    expect(first).toMatch(/^[0-9a-f]{16}$/);
    expect(second).toBe(first);
    expect(third).not.toBe(first);
  });
});

describe('compte local privilégié (secours)', () => {
  let admin: TestAccount;
  beforeEach(async () => {
    admin = await bench.addAccount('admin');
    bench.grant(admin.id, 'admin', null, true);
  });

  it('chaque connexion laisse une entrée d audit et un journal distincts', async () => {
    const service = bench.localLogin();
    await service.login(bench.attempt(admin));
    await service.login(bench.attempt(admin));
    const actions = bench.auditActions().filter((action) => action === 'login.emergency');
    expect(actions).toHaveLength(2);
    expect(bench.logs.lines.filter((line) => line['event'] === 'auth.emergency_login')).toHaveLength(2);
  });

  it('un mot de passe juste ne remet pas le compteur à zéro avant le second facteur', async () => {
    for (let count = 1; count < MAX_FAILURES; count++) await fail('admin');
    expect(await bench.localLogin().login(bench.attempt(admin))).toMatchObject({ accepted: true, mfaPending: true });
    expect(bench.account(admin.id).failed_logins).toBe(MAX_FAILURES - 1);
  });

  it('son verrouillage est signalé comme tel', async () => {
    for (let count = 0; count < MAX_FAILURES; count++) await fail('admin');
    const lock = bench.audit().find((record) => record.action === 'account.lock');
    expect(lock).toMatchObject({ target: admin.id, details: { emergencyAccount: true } });
    expect(bench.logs.lines.find((line) => line['event'] === 'auth.account_locked')).toMatchObject({ level: 'error' });
  });

  it("une connexion dont l'audit échoue n'ouvre pas de session", async () => {
    const recorder = {
      record: () => {
        throw new Error('audit indisponible');
      },
    };
    await expect(bench.localLogin({ recorder }).login(bench.attempt(admin))).rejects.toThrow('audit indisponible');
    expect(bench.sessionCount()).toBe(0);
  });
});
