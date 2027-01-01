import type { Db } from '#db/connection.js';
import { insertController, markReclaimed } from '#db/repos/account-controllers.js';
import type { ControlReason } from '#db/repos/account-controllers.types.js';
import {
  accountSecurityState,
  createLocalAccount,
  disableAccountRow,
  findAccountByUsername,
  listAccounts,
  setLoginCounter,
  updateAccountProfile,
  updatePasswordHash,
} from '#db/repos/accounts.js';
import type { AccountPage, AccountRecord } from '#db/repos/accounts.types.js';
import { revokeApiTokensOf } from '#db/repos/api-tokens.js';
import { tx } from '#db/tx.js';
import { neutralAuditText } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import { passwordProblem } from '../password-policy.js';
import { revokeAccountSessions } from '../sessions.js';
import type { RevocationReason } from '../sessions.types.js';
import { isUsername } from '../username.js';
import { requireAccount } from './access-change.js';
import type {
  AccountDetail,
  AccountList,
  AccountProfilePatch,
  IdentityCaller,
  IdentityDeps,
  IdentityStep,
  NewAccountInput,
} from './identity.types.js';
import { recordChange, stepOf } from './identity-audit.js';
import { accountRoles, isPrivilegedAccount } from './privilege.js';
import { closeRequestsOf } from './requester-requests.js';
import { keepingAnAdmin } from './role-effects.js';
import { requireAdminOrHost, requireAdminTokenOrHost } from './session-guard.js';

// Comptes : création, profil, désactivation, mot de passe posé par un admin. Un compte ne se supprime jamais (ses
// décisions et l'audit le citent). Sa réactivation est un changement de droits (access-change.ts).

const MAX_DISPLAY_NAME = 128;
const MAX_EMAIL = 254;
const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;
/** Contrôle, format, séparateurs de ligne, lettres sans dessin : invisibles ou trompeurs une fois affichés. */
const NOT_DISPLAYABLE = /[\p{C}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;

const fail = (code: string, message: string) => new LockmasterError(code, message);

export function accountDetail(db: Db, id: string): AccountDetail {
  return { ...requireAccount(db, id), roles: accountRoles(db, id) };
}

export function accountList(db: Db, page: AccountPage): AccountList {
  // Une ligne de plus que demandé dit s'il reste une suite.
  const rows = listAccounts(db, { after: page.after, limit: page.limit + 1 });
  const items = rows.slice(0, page.limit);
  const hasMore = rows.length > page.limit;
  return { items, nextCursor: hasMore ? (items.at(-1)?.id ?? null) : null };
}

function assertProfile({ displayName, email }: AccountProfilePatch): void {
  if (displayName !== undefined) {
    const isValid = displayName.length <= MAX_DISPLAY_NAME && !NOT_DISPLAYABLE.test(displayName);
    if (!isValid) throw fail('ACCOUNT_INVALID', 'nom affiché non conforme');
  }
  if (email === undefined || email === '') return;
  if (email.length > MAX_EMAIL || !EMAIL.test(email)) throw fail('ACCOUNT_INVALID', 'adresse e-mail non conforme');
}

function assertPassword(password: string): void {
  const problem = passwordProblem(password);
  if (problem === null) return;
  if (problem === 'too_short') throw fail('PASSWORD_WEAK', 'mot de passe trop court');
  throw fail('PASSWORD_INVALID', 'mot de passe non conforme');
}

/**
 * Note que l'appelant a choisi de quoi ouvrir le compte : lui-même, un mot de passe, ou l'adresse qui reçoit les liens
 * de réinitialisation. Rien pour la CLI : l'hôte est de confiance, qui le tient lit déjà la base.
 */
function recordControl(step: IdentityStep, caller: IdentityCaller, accountId: string, reason: ControlReason): void {
  if (caller.kind === 'cli') return;
  insertController(step.t, { accountId, at: step.now }, { adminId: caller.accountId, reason });
}

export async function createAccount(
  deps: IdentityDeps,
  caller: IdentityCaller,
  input: NewAccountInput,
): Promise<AccountDetail> {
  const { username, displayName, email, password } = input;
  if (!isUsername(username)) throw fail('ACCOUNT_INVALID', 'nom de compte non conforme');
  assertProfile({ displayName, email });
  assertPassword(password);
  // Contrôle avant le calcul scrypt, coûteux et asynchrone, puis de nouveau dans la transaction qui écrit.
  tx(deps.db, (t) => requireAdminOrHost(t, deps, caller));
  const passwordHash = await deps.passwords.hash(password);
  return tx(deps.db, (t) => {
    requireAdminOrHost(t, deps, caller);
    if (findAccountByUsername(t, username) !== undefined) throw fail('ACCOUNT_EXISTS', 'nom de compte déjà pris');
    const step = stepOf(t, deps, caller);
    const id = deps.newId();
    createLocalAccount(t, { id, username, passwordHash, now: step.now, createdBy: step.actor });
    updateAccountProfile(t, id, { displayName, email });
    recordControl(step, caller, id, 'created');
    if (email !== '') recordControl(step, caller, id, 'email');
    recordChange(step, 'account.create', id, { username: neutralAuditText(username), authSource: 'local' });
    return accountDetail(t, id);
  });
}

function requireLocal(account: AccountRecord): void {
  if (account.authSource === 'local') return;
  throw fail('ACCOUNT_DIRECTORY', "compte d'annuaire : profil et mot de passe se gèrent dans l'annuaire");
}

/**
 * Qui pose le mot de passe ou l'adresse d'un compte en prend le contrôle : pour un compte privilégié, ce serait
 * agir à sa place, donc approuver ses propres demandes (SEC-18). Seule la CLI, sur l'hôte, le peut.
 */
function assertNotPrivileged(step: IdentityStep, caller: IdentityCaller, accountId: string): void {
  if (caller.kind === 'cli' || !isPrivilegedAccount(step.t, accountId)) return;
  throw fail('ACCOUNT_PRIVILEGED', "compte admin, maintainer ou de secours : action réservée à l'hôte");
}

export function updateProfile(
  deps: IdentityDeps,
  caller: IdentityCaller,
  id: string,
  patch: AccountProfilePatch,
): AccountDetail {
  assertProfile(patch);
  return tx(deps.db, (t) => {
    requireAdminOrHost(t, deps, caller);
    const step = stepOf(t, deps, caller);
    const account = requireAccount(t, id);
    requireLocal(account);
    const displayName = patch.displayName ?? account.displayName;
    const email = patch.email ?? account.email;
    const fields: string[] = [];
    if (displayName !== account.displayName) fields.push('displayName');
    if (email !== account.email) fields.push('email');
    if (fields.length === 0) return accountDetail(t, id);
    if (fields.includes('email')) {
      assertNotPrivileged(step, caller, id);
      recordControl(step, caller, id, 'email');
    }
    updateAccountProfile(t, id, { displayName, email });
    recordChange(step, 'account.update', id, { fields });
    return accountDetail(t, id);
  });
}

/** Coupe tout accès ouvert du compte : sessions et jetons d'API (A2, SEC-08) ; rend le nombre de jetons révoqués. */
function revokeAccess(step: IdentityStep, userId: string, reason: RevocationReason): number {
  const { t, deps, actor, ip, now } = step;
  revokeAccountSessions(t, { recorder: deps.recorder, clock: deps.clock, actor, ip }, { userId, reason });
  return revokeApiTokensOf(t, userId, now);
}

/**
 * Désactivation immédiate, sans 4 yeux : face à un compte compromis, attendre un second admin coûterait plus cher
 * que de désactiver à tort. Celle d'un compte privilégié exige une session et se voit dans le journal. Faite depuis
 * l'application, elle ne rend pas l'autre admin seul (access-requests.ts) tant que l'hôte ne l'a pas confirmée.
 */
export function disableAccount(deps: IdentityDeps, caller: IdentityCaller, id: string): void {
  const byHost = caller.kind === 'cli';
  const isPrivileged = tx(deps.db, (t) => {
    requireAdminTokenOrHost(t, deps, caller);
    const step = stepOf(t, deps, caller);
    const account = requireAccount(t, id);
    const isConfirmable = byHost && accountSecurityState(t, id)?.disabledByHost === false;
    if (account.disabled && !isConfirmable) throw fail('ACCOUNT_DISABLED', 'compte déjà désactivé');
    const privileged = isPrivilegedAccount(t, id);
    if (privileged) requireAdminOrHost(t, deps, caller);
    keepingAnAdmin(t, () => disableAccountRow(t, id, byHost));
    closeRequestsOf(step, id);
    const revokedApiAccess = revokeAccess(step, id, 'account_disabled');
    recordChange(step, 'account.disable', id, { privileged, revokedApiAccess, confirmed: account.disabled });
    return privileged;
  });
  if (!isPrivileged) return;
  const message = byHost
    ? 'privileged account disabled on the host'
    : 'privileged account disabled: still counted as an administrator until confirmed on the host';
  deps.logger.warn({ event: 'access.privileged_account_disabled', accountId: id, byHost }, message);
}

/**
 * Mot de passe posé par un admin, ou par l'hôte. Pour l'hôte, c'est aussi le moyen d'arrêter un admin compromis, même
 * le dernier, qui ne se désactive pas : sessions, jetons et demandes en attente tombent avec l'ancien mot de passe.
 */
export async function setPassword(
  deps: IdentityDeps,
  caller: IdentityCaller,
  id: string,
  password: string,
): Promise<void> {
  assertPassword(password);
  const assertAllowed = (step: IdentityStep) => {
    requireAdminOrHost(step.t, deps, caller);
    requireLocal(requireAccount(step.t, id));
    assertNotPrivileged(step, caller, id);
  };
  // Contrôle avant le calcul scrypt, coûteux, puis de nouveau dans la transaction qui écrit.
  tx(deps.db, (t) => assertAllowed(stepOf(t, deps, caller)));
  const passwordHash = await deps.passwords.hash(password);
  tx(deps.db, (t) => {
    const step = stepOf(t, deps, caller);
    assertAllowed(step);
    updatePasswordHash(t, id, passwordHash);
    // L'hôte reprend le compte des mains d'un admin, sans lever ce contrôle : il le fait par releaseAccount.
    if (caller.kind === 'cli') markReclaimed(t, { accountId: id, at: step.now });
    else recordControl(step, caller, id, 'password');
    setLoginCounter(t, id, { failedLogins: 0, lockedUntil: null });
    closeRequestsOf(step, id);
    const revokedApiAccess = revokeAccess(step, id, 'password_change');
    recordChange(step, 'account.password_change', id, { revokedApiAccess });
  });
}
