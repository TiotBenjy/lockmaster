import type { Db } from '#db/connection.js';
import { accountSecurityState } from '#db/repos/accounts.js';
import { LockmasterError } from '#domain/errors.js';
import { type ChangeTarget, needsFourEyes } from './access-change.js';
import type { AccessChange } from './access-change.types.js';

// Qui tient vraiment un compte (SEC-18). Un admin qui connaît le mot de passe d'un compte agit à sa place : rendu
// admin, ce compte approuverait les demandes de celui qui l'a créé.

const GAINS: ReadonlySet<AccessChange['kind']> = new Set(['member.add', 'role.add', 'account.enable']);

/** Mot de passe ou adresse choisis par un admin, et titulaire pas encore passé derrière. */
function isHeldByAdmin(db: Db, accountId: string): boolean {
  const state = accountSecurityState(db, accountId);
  return state?.authSource === 'local' && state.passwordSetBy !== null;
}

/** Refuse admin, maintainer et secours à tout compte dont un admin a posé le mot de passe ou l'adresse. */
export function assertHoldersInControl(db: Db, change: AccessChange, target: ChangeTarget): void {
  if (!GAINS.has(change.kind) || !needsFourEyes(db, change, target)) return;
  const accountIds = target.members.map((member) => member.accountId);
  if (target.account !== null) accountIds.push(target.account.id);
  if (!accountIds.some((accountId) => isHeldByAdmin(db, accountId))) return;
  throw new LockmasterError(
    'ACCOUNT_PASSWORD_KNOWN',
    "mot de passe ou adresse choisis par un admin : le titulaire doit d'abord changer lui-même son mot de passe",
  );
}
