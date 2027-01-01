import { findAccountById } from '#db/repos/accounts.js';
import { effectiveRoles } from '#db/repos/groups.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { accountStanding } from '../account-standing.js';
import { reloadApiToken, tokenCan } from '../api-tokens.js';
import { isRecentlyElevated } from '../recent-elevation.js';
import { rolesAllow } from '../scope.js';
import { reloadSession } from '../sessions.js';
import type { IdentityCaller, IdentityDeps, SessionCaller } from './identity.types.js';

// Qui peut écrire (SEC-08, SEC-18), relu en base au début de la transaction même de l'action : le contrôle de la
// requête date de ses en-têtes, et un corps lent laisse le temps de perdre ses droits. Presque tout exige une session
// d'admin ; un jeton volé ne crée donc ni compte, ni droit, ni jeton, et n'ouvre ni n'approuve aucune demande.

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

/** Écriture réservée à une session d'admin ; l'hôte, de confiance, passe aussi. */
export function requireAdminOrHost(t: Tx, deps: IdentityDeps, caller: IdentityCaller): void {
  if (caller.kind !== 'cli') requireAdminSession(t, deps, caller);
}

/** Écriture qui ne fait que retirer un accès : un jeton `user:manage` encore valable suffit. */
export function requireAdminTokenOrHost(t: Tx, deps: IdentityDeps, caller: IdentityCaller): void {
  if (caller.kind !== 'token') {
    requireAdminOrHost(t, deps, caller);
    return;
  }
  const principal = reloadApiToken(t, caller.tokenId, deps.clock.now().getTime());
  const isAllowed = principal?.userId === caller.accountId && tokenCan(t, principal, 'user:manage', null);
  if (!isAllowed) throw new LockmasterError('ACCESS_DENIED', "jeton d'API sans droit d'administration valable");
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
