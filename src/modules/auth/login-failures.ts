import { createHmac } from 'node:crypto';
import { setLoginCounter } from '#db/repos/accounts.js';
import type { Tx } from '#db/tx.js';
import { accountStanding } from './account-standing.js';
import type { AfterCommit, LoginFailure, LoginFailureDeps } from './login-failures.types.js';

// Échec de connexion : compteur, verrouillage et audit dans une même transaction (invariant 9). Rien de ce que
// le client a saisi n'atteint l'audit ni les journaux : l'audit refuserait un texte invisible ou en forme de
// secret, et ce refus annulerait le compteur avec la transaction.
//
// Verrouillage (docs/02 §3.4) : par compte et non par adresse, pour une durée fixe que les essais suivants ne
// prolongent pas. Un tiers peut donc gêner un compte, de secours compris, tant qu'il insiste, mais jamais sans
// trace ni au-delà de la durée prévue après le dernier verrouillage.

const IDENTIFIER_DIGEST_LENGTH = 16;

/** Reconnaît un même identifiant d'un essai à l'autre, sans permettre de le retrouver depuis l'audit. */
function identifierDigest(username: string, key: string): string {
  return createHmac('sha256', key).update(username, 'utf8').digest('hex').slice(0, IDENTIFIER_DIGEST_LENGTH);
}

export function recordLoginFailure(t: Tx, deps: LoginFailureDeps, failure: LoginFailure): AfterCommit {
  const { account, reason, ip, now } = failure;
  const target = account?.id ?? null;
  const details: Record<string, string> = { reason };
  if (account === undefined) details['identifier'] = identifierDigest(failure.username, deps.identifierKey);
  deps.recorder.record(t, { at: now, actor: 'system', ip, action: 'login.failure', target, details });

  const logLock = reason === 'bad_password' ? countFailure(t, deps, failure) : undefined;
  return () => {
    deps.logger.info({ event: 'auth.login_failed', accountId: target, ip, ...details }, 'login refused');
    logLock?.();
  };
}

/** Compte un mauvais mot de passe ; au seuil, verrouille le compte et remet le compteur à zéro. */
function countFailure(t: Tx, deps: LoginFailureDeps, failure: LoginFailure): AfterCommit | undefined {
  const { account, ip, now } = failure;
  if (account === undefined) return undefined;
  const failedLogins = account.failedLogins + 1;
  if (failedLogins < deps.maxFailures) {
    setLoginCounter(t, account.id, { failedLogins, lockedUntil: null });
    return undefined;
  }
  const until = now + deps.lockoutMs;
  setLoginCounter(t, account.id, { failedLogins: 0, lockedUntil: until });
  const emergencyAccount = accountStanding(t, account, deps.mfaRequiredRoles).emergencyAccess;
  const details = { until, failures: failedLogins, emergencyAccount };
  deps.recorder.record(t, { at: now, actor: 'system', ip, action: 'account.lock', target: account.id, details });

  const entry = { event: 'auth.account_locked', accountId: account.id, ip, ...details };
  // Un compte de secours verrouillé peut priver l'équipe de son dernier accès : à traiter sans attendre.
  const level = emergencyAccount ? 'error' : 'warn';
  return () => deps.logger[level](entry, 'account locked after failed logins');
}
