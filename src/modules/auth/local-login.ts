import type { PasswordCheck, PasswordHash } from '#crypto/password.js';
import { completeLogin, findLoginAccount, updatePasswordHash } from '#db/repos/accounts.js';
import type { LoginAccount } from '#db/repos/accounts.types.js';
import { isBreakGlassMember } from '#db/repos/groups.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { recordedAddress } from '#net/client-address.js';
import { accountStanding } from './account-standing.js';
import type { LocalLoginDeps, LoginAttempt, LoginOutcome, LoginService } from './local-login.types.js';
import { recordLoginFailure } from './login-failures.js';
import type { AfterCommit, LoginRefusal } from './login-failures.types.js';
import { authenticateSession, openSession, revokeSession } from './sessions.js';

// Connexion par mot de passe local (docs/02 §3.4). Tout refus coûte un calcul scrypt et donne la même réponse,
// que le compte soit inconnu, désactivé, verrouillé, d'annuaire ou que le mot de passe soit faux. scrypt est
// asynchrone : le compte est relu dans la transaction finale, seule à décider, car il a pu être verrouillé,
// désactivé ou changer de mot de passe pendant le calcul.

const REFUSED: LoginOutcome = { accepted: false };

/** Ce qui est établi avant la transaction : le calcul scrypt n'y a pas sa place. */
interface Verification {
  /** Refus décidé sans regarder le mot de passe. */
  refusal: LoginRefusal | undefined;
  valid: boolean;
  /** Empreinte comparée au mot de passe. */
  verifiedHash: string | null;
  /** Empreinte aux paramètres courants, si l'ancienne ne l'était pas. */
  newHash: PasswordHash | undefined;
}

interface Decision {
  outcome: LoginOutcome;
  afterCommit: AfterCommit;
}

const hasCode = (error: unknown, code: string) => error instanceof LockmasterError && error.code === code;

export class LocalLogin implements LoginService {
  readonly #deps: LocalLoginDeps;

  constructor(deps: LocalLoginDeps) {
    this.#deps = deps;
  }

  async login(attempt: LoginAttempt): Promise<LoginOutcome> {
    const neutral: LoginAttempt = { ...attempt, ip: recordedAddress(attempt.ip) };
    const verification = await this.#verify(neutral);
    const decision = tx(this.#deps.db, (t) => this.#decide(t, neutral, verification));
    decision.afterCommit();
    return decision.outcome;
  }

  /** Refus indépendant du mot de passe ; undefined si le compte peut se connecter avec le bon. */
  #refusalOf(account: LoginAccount | undefined): LoginRefusal | undefined {
    if (account === undefined) return 'unknown_account';
    if (account.authSource !== 'local') return 'directory_account';
    if (account.disabled) return 'account_disabled';
    if (this.#deps.localLoginDisabled && !isBreakGlassMember(this.#deps.db, account.id)) return 'local_login_disabled';
    const isLocked = account.lockedUntil !== null && account.lockedUntil > this.#now();
    return isLocked ? 'account_locked' : undefined;
  }

  async #verify({ username, password, signal }: LoginAttempt): Promise<Verification> {
    const account = findLoginAccount(this.#deps.db, username);
    const refusal = this.#refusalOf(account);
    const verifiedHash = account?.passwordHash ?? null;
    if (refusal !== undefined || verifiedHash === null) {
      await this.#deps.passwords.verifyDummy(password, signal);
      return { refusal, valid: false, verifiedHash, newHash: undefined };
    }
    const { valid, needsRehash } = await this.#compare(password, verifiedHash, signal);
    // Sans `signal` : le mot de passe est vérifié, son résultat doit être enregistré même si le client est parti.
    const newHash = valid && needsRehash ? await this.#rehash(password) : undefined;
    return { refusal, valid, verifiedHash, newHash };
  }

  async #compare(password: string, storedHash: string, signal: AbortSignal | undefined): Promise<PasswordCheck> {
    try {
      return await this.#deps.passwords.verify(password, storedHash, signal);
    } catch (error) {
      if (!hasCode(error, 'PASSWORD_HASH_INVALID')) throw error;
      // Base altérée ou paramètres trop anciens : refus au même coût, signalé à l'exploitant.
      this.#deps.logger.error({ event: 'auth.password_hash_invalid' }, 'stored password hash is unreadable');
      return this.#deps.passwords.verifyDummy(password, signal);
    }
  }

  /** Le re-hachage est facultatif : une file pleine le reporte à la connexion suivante. */
  async #rehash(password: string): Promise<PasswordHash | undefined> {
    try {
      return await this.#deps.passwords.hash(password);
    } catch (error) {
      if (hasCode(error, 'PASSWORD_HASHER_BUSY')) return undefined;
      throw error;
    }
  }

  #decide(t: Tx, attempt: LoginAttempt, verification: Verification): Decision {
    const account = findLoginAccount(t, attempt.username);
    const refusal = this.#finalRefusal(account, verification);
    if (account !== undefined && refusal === undefined) {
      return this.#accept(t, attempt, account, verification.newHash);
    }
    const { username, ip } = attempt;
    const reason = refusal ?? 'unknown_account';
    const failure = { account, username, reason, ip, now: this.#now() };
    return { outcome: REFUSED, afterCommit: recordLoginFailure(t, this.#deps, failure) };
  }

  #finalRefusal(account: LoginAccount | undefined, verification: Verification): LoginRefusal | undefined {
    const refusal = verification.refusal ?? this.#refusalOf(account);
    if (refusal !== undefined) return refusal;
    if (account?.passwordHash !== verification.verifiedHash) return 'account_changed';
    return verification.valid ? undefined : 'bad_password';
  }

  #accept(t: Tx, attempt: LoginAttempt, account: LoginAccount, newHash: PasswordHash | undefined): Decision {
    const { recorder, logger, sessions, mfaRequiredRoles } = this.#deps;
    const { ip, userAgent } = attempt;
    const now = this.#now();
    const { mfaRequired: mfaPending, emergencyAccess } = accountStanding(t, account, mfaRequiredRoles);
    // Sinon, qui connaît le mot de passe effacerait ses échecs au second facteur et l'essaierait sans limite.
    if (!mfaPending) completeLogin(t, account.id, now);
    if (newHash !== undefined) updatePasswordHash(t, account.id, newHash);

    this.#replaceBrowserSession(t, attempt, account.id);
    const session = openSession(t, sessions, { userId: account.id, mfaMethod: null, ip, userAgent }, now);
    const entry = { at: now, actor: account.id, ip, target: account.id, details: { mfaPending } };
    recorder.record(t, { ...entry, action: 'login.success' });
    if (emergencyAccess) recorder.record(t, { ...entry, action: 'login.emergency' });

    const afterCommit = () => {
      const fields = { accountId: account.id, ip, mfaPending };
      logger.info({ event: 'auth.login', ...fields }, 'login accepted');
      if (emergencyAccess) {
        logger.warn({ event: 'auth.emergency_login', ...fields }, 'login with a privileged local account');
      }
    };
    return { outcome: { accepted: true, sessionToken: session.token, mfaPending }, afterCommit };
  }

  /** Un navigateur ne porte qu'une session : celle d'avant la connexion ne doit pas lui survivre. */
  #replaceBrowserSession(t: Tx, { cookieHeader, ip }: LoginAttempt, actor: string): void {
    const { recorder, clock, sessions } = this.#deps;
    const previous = authenticateSession(t, cookieHeader, sessions, this.#now());
    if (previous !== null) revokeSession(t, { recorder, clock, actor, ip }, previous, 'replaced');
  }

  #now(): number {
    return this.#deps.clock.now().getTime();
  }
}
