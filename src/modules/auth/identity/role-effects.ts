import { markAccountElevated } from '#db/repos/accounts.js';
import { revokeApiTokensOf } from '#db/repos/api-tokens.js';
import { listAdmins } from '#db/repos/group-admin.js';
import { effectiveRoles, isBreakGlassMember } from '#db/repos/groups.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { gainsRights } from '../scope.js';
import type { RoleGrant } from '../scope.types.js';
import { revokeAccountSessions } from '../sessions.js';
import type { IdentityStep } from './identity.types.js';
import { recordChange } from './identity-audit.js';
import { isPrivilegedRole } from './privilege.js';
import { closeRequestsOf } from './requester-requests.js';

// Effets d'un changement de rôle sur les comptes touchés, dans la transaction du changement (A2, SEC-08) : sessions
// révoquées si les rôles effectifs changent, `elevated_at` posé si le compte y gagne un droit, jetons révoqués s'il
// y gagne un pouvoir de décision, demandes à 4 yeux closes s'il n'est plus admin.

/** Un admin local se connecte même si l'annuaire est en panne (ADR-0010 §3) : lui seul compte ici. */
function hasLocalAdmin(t: Tx): boolean {
  return listAdmins(t).some((admin) => admin.authSource === 'local' && !admin.disabled);
}

/** Exécute `change`, puis l'annule par LAST_ADMIN s'il prive l'instance de son dernier admin local actif. */
export function keepingAnAdmin(t: Tx, change: () => void): void {
  const hadAdmin = hasLocalAdmin(t);
  change();
  if (hadAdmin && !hasLocalAdmin(t)) {
    throw new LockmasterError('LAST_ADMIN', "refusé : l'instance n'aurait plus aucun administrateur local actif");
  }
}

const grantKeys = (grants: readonly RoleGrant[]) =>
  grants
    .map((grant) => `${grant.role} ${grant.repoId ?? ''}`)
    .sort()
    .join('\n');

interface Standing {
  grants: RoleGrant[];
  isBreakGlass: boolean;
}

const standingOf = (t: Tx, userId: string): Standing => ({
  grants: effectiveRoles(t, userId),
  isBreakGlass: isBreakGlassMember(t, userId),
});

/** Vrai si le compte reçoit admin, maintainer (où que ce soit) ou l'entrée dans un groupe de secours. */
function gainsDecisionPower(before: Standing, after: Standing): boolean {
  if (after.isBreakGlass && !before.isBreakGlass) return true;
  const isHeld = (grant: RoleGrant) =>
    before.grants.some((held) => held.role === grant.role && held.repoId === grant.repoId);
  return after.grants.some((grant) => isPrivilegedRole(grant.role) && !isHeld(grant));
}

const isAdmin = ({ grants }: Standing) => grants.some((grant) => grant.role === 'admin');

/**
 * Point unique de remise à zéro d'un compte qui accède à admin, maintainer ou au secours, à l'application du
 * changement : ce qui ouvrait le compte avant n'ouvre pas le compte élevé. Les jetons y sont révoqués : créés avant
 * l'élévation, ils vaudraient soudain bien plus que ce que leur titulaire leur a confié. Le second facteur, les codes de
 * récupération, l'inscription et les réinitialisations en cours s'effaceront ici aussi (docs/02 §3.5).
 */
function resetElevatedAccount(step: IdentityStep, userId: string): void {
  const count = revokeApiTokensOf(step.t, userId, step.now);
  if (count > 0) recordChange(step, 'token.revoke_all', userId, { reason: 'privilege_gain', count });
}

function applyRoleEffects(step: IdentityStep, userId: string, before: Standing): void {
  const { t, deps, now, actor, ip } = step;
  const after = standingOf(t, userId);
  if (gainsDecisionPower(before, after)) resetElevatedAccount(step, userId);
  if (isAdmin(before) && !isAdmin(after)) closeRequestsOf(step, userId);
  if (grantKeys(before.grants) === grantKeys(after.grants)) return;
  const administration = { recorder: deps.recorder, clock: deps.clock, actor, ip };
  revokeAccountSessions(t, administration, { userId, reason: 'role_change' });
  if (gainsRights(before.grants, after.grants)) markAccountElevated(t, userId, now);
}

/** Exécute `change` et en tire les conséquences pour ces comptes. */
export function withRoleEffects(step: IdentityStep, accountIds: readonly string[], change: () => void): void {
  const before = accountIds.map((userId) => ({ userId, standing: standingOf(step.t, userId) }));
  keepingAnAdmin(step.t, change);
  for (const { userId, standing } of before) applyRoleEffects(step, userId, standing);
}
