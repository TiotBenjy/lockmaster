import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createWebAccess } from '#auth/web-access.js';
import { PasswordHasher } from '#crypto/password.js';
import { LockmasterError } from '#domain/errors.js';
import { SESSION_POLICY, type TestAccount } from '#test/helpers/auth-bench.js';
import { LOCKOUT_MS, LoginBench, MAX_FAILURES } from '#test/helpers/login-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// Connexion locale (docs/02 §3.4) : refus indiscernables, verrouillage par compte, re-hachage, rotation.

const REFUSED = { accepted: false };
let bench: LoginBench;
let alice: TestAccount;

beforeEach(async () => {
  bench = new LoginBench('login');
  alice = await bench.addAccount('alice');
});
afterEach(() => bench.close());

const login = (account: Pick<TestAccount, 'username' | 'password'>) => bench.localLogin().login(bench.attempt(account));
const wrong = (account: TestAccount) => ({ username: account.username, password: testPassword() });

async function fail(account: TestAccount, times: number): Promise<void> {
  for (let count = 0; count < times; count++) expect(await login(wrong(account))).toEqual(REFUSED);
}

describe('connexion réussie', () => {
  it('ouvre une session utilisable, remet le compteur à zéro et laisse une entrée d audit', async () => {
    await fail(alice, 2);
    expect(bench.account(alice.id).failed_logins).toBe(2);
    const outcome = await login({ ...alice, username: 'ALICE' });
    if (!outcome.accepted) throw new Error('connexion refusée');
    expect(outcome.mfaPending).toBe(false);
    const access = createWebAccess({
      db: bench.db,
      clock: bench.clock,
      sessions: SESSION_POLICY,
      mfaRequiredRoles: [],
    });
    const cookie = `__Host-lockmaster_session=${outcome.sessionToken}`;
    expect(access.authenticate(cookie)?.userId).toBe(alice.id);
    expect(bench.account(alice.id)).toMatchObject({ failed_logins: 0, last_login_at: bench.now() });
    expect(bench.audit().at(-1)).toMatchObject({
      action: 'login.success',
      actor: alice.id,
      target: alice.id,
      ip: '192.0.2.10',
      details: { mfaPending: false },
    });
  });

  it('remplace la session que portait le navigateur, sans toucher aux autres', async () => {
    const previous = bench.openSession(alice.id);
    bench.openSession(alice.id);
    const attempt = bench.attempt(alice, { cookieHeader: previous.cookie });
    expect(await bench.localLogin().login(attempt)).toMatchObject({ accepted: true });
    expect(bench.sessionCount()).toBe(2);
    expect(bench.audit()[0]).toMatchObject({ action: 'session.revoke', details: { reason: 'replaced', count: 1 } });
  });

  it("recalcule l'empreinte quand ses paramètres ont changé", async () => {
    const stronger = new PasswordHasher({ threadPoolSize: 5, concurrency: 3, params: { N: 2 ** 11, r: 8, p: 1 } });
    const before = bench.account(alice.id).password_hash;
    expect(await bench.localLogin({ passwords: stronger }).login(bench.attempt(alice))).toMatchObject({
      accepted: true,
    });
    const after = bench.account(alice.id).password_hash ?? '';
    expect(after).not.toBe(before);
    expect(stronger.isCurrent(after)).toBe(true);
    expect((await stronger.verify(alice.password, after)).valid).toBe(true);
  });

  it('un re-hachage impossible ne bloque pas la connexion', async () => {
    const stronger = new PasswordHasher({ threadPoolSize: 5, concurrency: 3, params: { N: 2 ** 11, r: 8, p: 1 } });
    const passwords = {
      verify: (password: string, stored: string) => stronger.verify(password, stored),
      verifyDummy: (password: string) => stronger.verifyDummy(password),
      hash: async () => {
        throw new LockmasterError('PASSWORD_HASHER_BUSY', 'file pleine');
      },
    };
    const before = bench.account(alice.id).password_hash;
    expect(await bench.localLogin({ passwords }).login(bench.attempt(alice))).toMatchObject({ accepted: true });
    expect(bench.account(alice.id).password_hash).toBe(before);
  });
});

describe('refus indiscernables', () => {
  it.each([
    ['compte inconnu', 'unknown_account', () => ({ username: 'personne', password: testPassword() })],
    ['mauvais mot de passe', 'bad_password', () => wrong(alice)],
    [
      'compte désactivé',
      'account_disabled',
      () => {
        bench.db.prepare('UPDATE account SET disabled = 1').run();
        return alice;
      },
    ],
    [
      'compte verrouillé',
      'account_locked',
      () => {
        bench.db.prepare('UPDATE account SET locked_until = ?').run(bench.now() + 1);
        return alice;
      },
    ],
    [
      "compte d'annuaire",
      'directory_account',
      () => {
        bench.moveToDirectory(alice.id);
        return alice;
      },
    ],
    [
      'empreinte illisible en base',
      'bad_password',
      () => {
        bench.db.prepare("UPDATE account SET password_hash = 'illisible'").run();
        return alice;
      },
    ],
  ])('%s : même réponse, un seul calcul scrypt complet, motif dans l audit seul', async (_label, reason, prepare) => {
    const credentials = prepare();
    bench.derivations = 0;
    expect(await login(credentials)).toEqual(REFUSED);
    // Une empreinte illisible échoue avant tout calcul : le calcul factice la remplace.
    expect(bench.derivations).toBe(reason === 'bad_password' && credentials === alice ? 2 : 1);
    expect(bench.sessionCount()).toBe(0);
    expect(bench.audit()).toMatchObject([{ action: 'login.failure', actor: 'system', details: { reason } }]);
  });

  it('une file scrypt pleine est refusée aussitôt, sans compter un échec', async () => {
    const passwords = new PasswordHasher({
      threadPoolSize: 3,
      concurrency: 1,
      maxQueue: 1,
      params: { N: 2 ** 10, r: 8, p: 1 },
    });
    const service = bench.localLogin({ passwords });
    const results = await Promise.allSettled([1, 2, 3, 4].map(() => service.login(bench.attempt(wrong(alice)))));
    const rejected = results.filter((result) => result.status === 'rejected');
    expect(rejected).toHaveLength(2);
    for (const result of rejected) expect(result.reason).toMatchObject({ code: 'PASSWORD_HASHER_BUSY' });
    expect(bench.account(alice.id).failed_logins).toBe(2);
  });
});

describe('verrouillage par compte', () => {
  it('refuse le bon mot de passe pendant la durée prévue, puis l accepte', async () => {
    await fail(alice, MAX_FAILURES);
    expect(bench.account(alice.id).locked_until).toBe(bench.now() + LOCKOUT_MS);
    expect(await login(alice)).toEqual(REFUSED);
    bench.clock.advance(LOCKOUT_MS);
    expect(await login(alice)).toMatchObject({ accepted: true });
    expect(bench.account(alice.id)).toMatchObject({ failed_logins: 0, locked_until: null });
  });

  it('laisse une entrée d audit et un journal distincts', async () => {
    await fail(alice, MAX_FAILURES);
    const lock = bench.audit().filter((record) => record.action === 'account.lock');
    expect(lock).toMatchObject([
      { actor: 'system', target: alice.id, ip: '192.0.2.10', details: { until: bench.now() + LOCKOUT_MS } },
    ]);
    expect(bench.logs.text()).toContain('auth.account_locked');
  });

  it('les essais pendant le verrouillage ne le prolongent pas, et laissent chacun leur trace', async () => {
    await fail(alice, MAX_FAILURES);
    const { locked_until } = bench.account(alice.id);
    bench.clock.advance(LOCKOUT_MS / 2);
    await fail(alice, MAX_FAILURES + 1);
    expect(bench.account(alice.id)).toMatchObject({ locked_until, failed_logins: 0 });
    const reasons = bench.audit().map((record) => record.details['reason']);
    expect(reasons.filter((reason) => reason === 'account_locked')).toHaveLength(MAX_FAILURES + 1);
  });

  it('un verrouillage survenu pendant le calcul refuse le bon mot de passe', async () => {
    const { promise: gate, resolve: release } = Promise.withResolvers<void>();
    const passwords = {
      hash: (password: string) => bench.passwords.hash(password),
      verifyDummy: (password: string) => bench.passwords.verifyDummy(password),
      verify: async (password: string, stored: string) => {
        const check = await bench.passwords.verify(password, stored);
        await gate;
        return check;
      },
    };
    const late = bench.localLogin({ passwords }).login(bench.attempt(alice));
    await fail(alice, MAX_FAILURES);
    release();
    expect(await late).toEqual(REFUSED);
    expect(bench.sessionCount()).toBe(0);
  });

  it('des essais simultanés comptent tous', async () => {
    const service = bench.localLogin();
    const attempts = Array.from({ length: MAX_FAILURES }, () => service.login(bench.attempt(wrong(alice))));
    await Promise.all(attempts);
    expect(bench.account(alice.id).locked_until).toBe(bench.now() + LOCKOUT_MS);
  });

  it('un mot de passe changé ou un compte désactivé pendant le calcul est refusé', async () => {
    const service = bench.localLogin();
    const otherHash = await bench.passwords.hash(testPassword());
    const ownHash = bench.account(alice.id).password_hash;
    const changed = service.login(bench.attempt(alice));
    bench.db.prepare('UPDATE account SET password_hash = ?').run(otherHash);
    expect(await changed).toEqual(REFUSED);
    bench.db.prepare('UPDATE account SET password_hash = ?').run(ownHash);
    const disabled = service.login(bench.attempt(alice));
    bench.db.prepare('UPDATE account SET disabled = 1').run();
    expect(await disabled).toEqual(REFUSED);
    expect(bench.audit().map((record) => record.details['reason'])).toEqual(['account_changed', 'account_disabled']);
  });
});

describe('auth.directory.disable_local_login (ADR-0010 §4)', () => {
  it('refuse les comptes locaux, jamais ceux du groupe de secours', async () => {
    const service = bench.localLogin({ localLoginDisabled: true });
    expect(await service.login(bench.attempt(alice))).toEqual(REFUSED);
    expect(bench.audit()).toMatchObject([{ details: { reason: 'local_login_disabled' } }]);
    bench.grant(alice.id, 'admin', null, true);
    expect(await service.login(bench.attempt(alice))).toMatchObject({ accepted: true });
  });
});
