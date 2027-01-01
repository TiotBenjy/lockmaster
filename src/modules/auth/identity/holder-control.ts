import type { Db } from '#db/connection.js';
import { controllersOf, isControllerOf, isHeldByAdmin, liftControllers } from '#db/repos/account-controllers.js';
import type { AccountController } from '#db/repos/account-controllers.types.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { type ChangeTarget, isElevation, requireAccount } from './access-change.js';
import type { AccessChange } from './access-change.types.js';
import type { IdentityCaller, IdentityDeps } from './identity.types.js';
import { recordChange, stepOf } from './identity-audit.js';

// Qui tient vraiment un compte (SEC-18). Un admin qui connaît le mot de passe d'un compte agit à sa place : rendu
// admin, ce compte approuverait les demandes de celui qui l'a créé.

/** Refus dû à des comptes précis, nommés dans la réponse : l'appelant est toujours un admin. */
export class BlockingAccountsError extends LockmasterError {
  readonly accounts: readonly string[];

  constructor(code: string, message: string, accounts: readonly string[]) {
    super(code, `${message} : ${accounts.join(', ')}`);
    this.name = 'BlockingAccountsError';
    this.accounts = accounts;
  }
}

/** Noms, triés, des comptes touchés par le changement et qui répondent au critère. */
function touchedAccounts(db: Db, target: ChangeTarget, matches: (accountId: string) => boolean): string[] {
  const accountIds = new Set(target.members.map((member) => member.accountId));
  if (target.account !== null) accountIds.add(target.account.id);
  const matching = [...accountIds].filter(matches);
  return matching.map((accountId) => requireAccount(db, accountId).username).sort();
}

/** Refuse l'élévation d'un compte dont le mot de passe ou l'adresse viennent d'un admin, sans le titulaire derrière. */
export function assertHoldersInControl(db: Db, target: ChangeTarget): void {
  const held = touchedAccounts(db, target, (accountId) => isHeldByAdmin(db, accountId));
  if (held.length === 0) return;
  const message = 'mot de passe ou adresse choisis par un admin, que le titulaire doit changer lui-même';
  throw new BlockingAccountsError('ACCOUNT_PASSWORD_KNOWN', message, held);
}

/**
 * Refuse l'approbation d'une élévation par un admin qui a pu ouvrir l'un des comptes élevés, même si le titulaire a
 * changé son mot de passe depuis : rien ne distingue le titulaire de l'admin qui connaissait l'ancien.
 */
export function assertApproverIndependent(
  db: Db,
  change: AccessChange,
  target: ChangeTarget,
  approverId: string,
): void {
  if (!isElevation(db, change, target)) return;
  const controlled = touchedAccounts(db, target, (accountId) => isControllerOf(db, approverId, accountId));
  if (controlled.length === 0) return;
  const message = "l'approbateur a créé ces comptes, ou choisi leur mot de passe ou leur adresse";
  throw new BlockingAccountsError('ACCESS_APPROVER_CONTROLLER', message, controlled);
}

/** Levée par l'hôte, après vérification hors bande : les contrôleurs connus jusqu'ici ne comptent plus. */
export function releaseAccount(deps: IdentityDeps, caller: IdentityCaller, accountId: string): AccountController[] {
  if (caller.kind !== 'cli') throw new LockmasterError('ACCESS_DENIED', "action réservée à la CLI, sur l'hôte");
  return tx(deps.db, (t) => {
    requireAccount(t, accountId);
    const controllers = controllersOf(t, accountId);
    if (controllers.length === 0) throw new LockmasterError('ACCOUNT_NOT_CONTROLLED', 'aucun admin ne tient ce compte');
    const step = stepOf(t, deps, caller);
    liftControllers(t, { accountId, at: step.now });
    const lifted = controllers.map(({ adminId, reason }) => `${adminId} ${reason}`);
    recordChange(step, 'account.release', accountId, { controllers: lifted });
    return controllers;
  });
}
