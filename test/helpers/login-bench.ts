import { LocalLogin } from '#auth/local-login.js';
import type { LocalLoginDeps, LoginAttempt } from '#auth/local-login.types.js';
import { createLogger } from '#log';
import { AuthBench, MINUTE_MS, SESSION_POLICY, type TestAccount } from './auth-bench.js';
import { LogCapture, testConfig } from './deps.js';

export const MAX_FAILURES = 5;
export const LOCKOUT_MS = 15 * MINUTE_MS;

/** Banc de la connexion locale : compte les calculs scrypt et capture les journaux. */
export class LoginBench extends AuthBench {
  readonly logs = new LogCapture();
  /** Calculs scrypt demandés par la connexion, réels ou factices. */
  derivations = 0;

  localLogin(patch: Partial<LocalLoginDeps> = {}): LocalLogin {
    const { passwords } = this;
    return new LocalLogin({
      db: this.db,
      recorder: this.recorder,
      clock: this.clock,
      logger: createLogger(testConfig().log, this.logs),
      passwords: {
        hash: (password) => passwords.hash(password),
        verify: (password, stored, signal) => {
          this.derivations += 1;
          return passwords.verify(password, stored, signal);
        },
        verifyDummy: (password, signal) => {
          this.derivations += 1;
          return passwords.verifyDummy(password, signal);
        },
      },
      identifierKey: 'clé de test',
      sessions: SESSION_POLICY,
      mfaRequiredRoles: ['admin', 'maintainer'],
      maxFailures: MAX_FAILURES,
      lockoutMs: LOCKOUT_MS,
      localLoginDisabled: false,
      ...patch,
    });
  }

  attempt(account: Pick<TestAccount, 'username' | 'password'>, patch: Partial<LoginAttempt> = {}): LoginAttempt {
    const { username, password } = account;
    return { username, password, ip: '192.0.2.10', userAgent: 'test', cookieHeader: undefined, ...patch };
  }
}
