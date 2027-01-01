import { findAccountById } from '#db/repos/accounts.js';
import { effectiveRoles } from '#db/repos/groups.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { accountStanding } from '../account-standing.js';
import { isRecentlyElevated } from '../recent-elevation.js';
import { rolesAllow } from '../scope.js';
import { reloadSession } from '../sessions.js';
import type { IdentityCaller, IdentityDeps, SessionCaller } from './identity.types.js';

// Actions qu'un jeton d'API ne permet jamais (SEC-08, SEC-18) : elles exigent une session, relue avec son compte et
// ses rôles dans la transaction même de l'action. Un jeton volé ne peut donc ni créer un jeton, ni ouvrir ou
// approuver une demande à 4 yeux.

/** Session encore valable, second facteur validé si le compte y est soumis ; SESSION_REQUIRED sinon. */
export function requireSession(t: Tx, deps: IdentityDeps, caller: IdentityCaller): SessionCaller {
  const refused = new LockmasterError('SESSION_REQUIRED', 'action réservée à une session valable');
  if (caller.kind !== 'session') throw refused;
  const ref = { id: caller.sessionId, userId: caller.accountId };
  const session = reloadSession(t, ref, deps.sessions, deps.clock.now().getTime());
  if (session === null) throw refused;
  const account = { id: session.userId, authSource: session.authSource, totpEnabled: session.totpEnabled };
  const { mfaRequired } = accountStanding(t, account, deps.mfaRequiredRoles);
  if (mfaRequired && !session.mfaPassed) throw refused;
  return caller;
}

export function canAdminister(t: Tx, accountId: string): boolean {
  return rolesAllow(effectiveRoles(t, accountId), 'user:manage', null);
}

export function requireAdminSession(t: Tx, deps: IdentityDeps, caller: IdentityCaller): SessionCaller {
  const session = requireSession(t, deps, caller);
  if (!canAdminister(t, session.accountId)) throw new LockmasterError('ACCESS_DENIED', 'rôle admin requis');
  return session;
}

/** Admin qui n'est pas le demandeur et l'est depuis assez longtemps pour décider (SEC-08). */
export function requireApprover(t: Tx, deps: IdentityDeps, caller: IdentityCaller, requestedBy: string): SessionCaller {
  const session = requireAdminSession(t, deps, caller);
  if (session.accountId === requestedBy) {
    throw new LockmasterError('ACCESS_FOUR_EYES', 'le demandeur ne décide pas de sa propre demande');
  }
  const account = findAccountById(t, session.accountId);
  if (account === undefined || isRecentlyElevated(account, deps.clock.now().getTime())) {
    throw new LockmasterError('ACCESS_APPROVER_RECENT', 'compte créé ou élevé depuis moins de 24 heures');
  }
  return session;
}
