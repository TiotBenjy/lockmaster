import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createWebAccess } from '#auth/web-access.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import type { Role } from '#db/schema.js';
import { describeWebAccessContract } from '#test/contracts/web-access.contract.js';
import { AuthBench, MINUTE_MS, SESSION_POLICY } from '#test/helpers/auth-bench.js';

// Contrôle d'accès de l'interface web sur de vraies sessions : compte, rôles et second facteur relus en base à
// chaque requête (invariant 7, A2, SEC-10).

let bench: AuthBench;
beforeEach(() => {
  bench = new AuthBench('web-access');
  bench.addRepository('R1', 'debian');
  bench.addRepository('R2', 'alpine');
});
afterEach(() => bench.close());

function accessWith(mfaRequiredRoles: readonly Role[]) {
  return createWebAccess({ db: bench.db, clock: bench.clock, sessions: SESSION_POLICY, mfaRequiredRoles });
}

let accounts = 0;
/** Compte sans mot de passe utilisable : ces tests ne passent pas par la connexion. */
function addAccount(): string {
  accounts += 1;
  const id = bench.newId();
  const passwordHash = 'scrypt$x' as PasswordHash;
  createLocalAccount(bench.db, { id, username: `compte-${accounts}`, passwordHash, now: bench.now() });
  return id;
}

describeWebAccessContract(() => {
  const repositories = { debian: 'R1', alpine: 'R2' };
  return {
    access: accessWith(['admin', 'maintainer']),
    readerOf(repoName) {
      const id = addAccount();
      bench.grant(id, 'reader', repoName === null ? null : repositories[repoName]);
      return bench.openSession(id).cookie;
    },
    readerAwaitingMfa() {
      const id = addAccount();
      bench.grant(id, 'reader');
      bench.db.prepare('UPDATE account SET totp_enabled = 1 WHERE id = ?').run(id);
      return bench.openSession(id).cookie;
    },
    withoutRights: () => bench.openSession(addAccount()).cookie,
  };
});

describe('second facteur exigé', () => {
  const pendingFor = (id: string, roles: readonly Role[] = ['admin', 'maintainer']) =>
    accessWith(roles).authenticate(bench.openSession(id).cookie)?.mfaPending;

  it.each([
    ['admin', null, true],
    ['maintainer', 'R1', true],
    ['uploader', null, false],
    ['auditor', null, false],
  ] as const)('rôle %s (dépôt %s) : %s', (role, repoId, expected) => {
    const id = addAccount();
    bench.grant(id, role, repoId);
    expect(pendingFor(id)).toBe(expected);
  });

  it('un compte de secours y est toujours soumis, même si la configuration n exige rien', () => {
    const id = addAccount();
    bench.grant(id, 'admin', null, true);
    expect(pendingFor(id, [])).toBe(true);
  });

  it('une session qui a validé son second facteur a ses droits', () => {
    const id = addAccount();
    bench.grant(id, 'admin');
    const access = accessWith(['admin']);
    const principal = access.authenticate(bench.openSession(id, { mfaMethod: 'totp' }).cookie);
    if (principal === null) throw new Error('session refusée');
    expect(principal.mfaPending).toBe(false);
    expect(access.allows(principal, 'settings:manage', null)).toBe(true);
  });
});

describe('relecture en base à chaque requête', () => {
  it('suit un rôle retiré, puis un rôle qui exige le second facteur', () => {
    const id = addAccount();
    bench.grant(id, 'uploader');
    const { cookie } = bench.openSession(id);
    const access = accessWith(['admin']);
    const mayUpload = () => {
      const principal = access.authenticate(cookie);
      if (principal === null) throw new Error('session refusée');
      return access.allows(principal, 'pkg:upload', 'debian');
    };
    expect(mayUpload()).toBe(true);
    bench.db.prepare('DELETE FROM group_role').run();
    expect(mayUpload()).toBe(false);
    bench.grant(id, 'admin');
    expect(access.authenticate(cookie)?.mfaPending).toBe(true);
    expect(mayUpload()).toBe(false);
  });

  it('refuse un compte désactivé et une session expirée', () => {
    const access = accessWith([]);
    const first = addAccount();
    const { cookie } = bench.openSession(first);
    bench.db.prepare('UPDATE account SET disabled = 1 WHERE id = ?').run(first);
    expect(access.authenticate(cookie)).toBeNull();
    const second = bench.openSession(addAccount());
    bench.clock.advance(30 * MINUTE_MS);
    expect(access.authenticate(second.cookie)).toBeNull();
  });
});

describe('compte local privilégié (ADR-0010 §4)', () => {
  const emergencyFor = (id: string) => accessWith([]).authenticate(bench.openSession(id).cookie)?.emergencyAccess;

  it.each([
    ['admin', null, true],
    ['maintainer', 'R1', true],
    ['uploader', null, false],
  ] as const)('rôle %s (dépôt %s) : %s', (role, repoId, expected) => {
    const id = addAccount();
    bench.grant(id, role, repoId);
    expect(emergencyFor(id)).toBe(expected);
  });

  it("ne concerne pas un compte d'annuaire", () => {
    const id = addAccount();
    bench.grant(id, 'admin');
    bench.moveToDirectory(id);
    expect(emergencyFor(id)).toBe(false);
  });
});
