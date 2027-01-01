import { markAccountElevated } from '#db/repos/accounts.js';
import { activeAdmins } from '#db/repos/group-admin.js';
import { effectiveRoles } from '#db/repos/groups.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { gainsRights } from '../scope.js';
import type { RoleGrant } from '../scope.types.js';
import { revokeAccountSessions } from '../sessions.js';
import type { IdentityStep } from './identity.types.js';

// Effets d'un changement de rôle sur les comptes touchés, dans la transaction du changement (A2, SEC-08) : sessions
// révoquées si les rôles effectifs changent, `elevated_at` posé si le compte y gagne un droit.

/** Un admin local se connecte même si l'annuaire est en panne (ADR-0010 §3) : lui seul compte ici. */
function hasLocalAdmin(t: Tx): boolean {
  return activeAdmins(t).some((admin) => admin.authSource === 'local');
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

/** Exécute `change` et en tire les conséquences pour ces comptes. */
export function withRoleEffects(step: IdentityStep, accountIds: readonly string[], change: () => void): void {
  const { t, deps, now, actor, ip } = step;
  const before = accountIds.map((userId) => ({ userId, grants: effectiveRoles(t, userId) }));
  keepingAnAdmin(t, change);
  for (const { userId, grants } of before) {
    const after = effectiveRoles(t, userId);
    if (grantKeys(grants) === grantKeys(after)) continue;
    const administration = { recorder: deps.recorder, clock: deps.clock, actor, ip };
    revokeAccountSessions(t, administration, { userId, reason: 'role_change' });
    if (gainsRights(grants, after)) markAccountElevated(t, userId, now);
  }
}
