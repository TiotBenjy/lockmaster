import type { Db } from '#db/connection.js';
import { accountGroups, listGroupRoles } from '#db/repos/group-admin.js';
import { effectiveRoles, isBreakGlassMember } from '#db/repos/groups.js';
import type { Role } from '#db/schema.js';
import type { AccountRole } from './identity.types.js';

// Comptes et rôles privilégiés (SEC-18) : ceux qui publient, lèvent un blocage ou administrent l'instance.

const FOUR_EYES_ROLES: ReadonlySet<Role> = new Set(['admin', 'maintainer']);

export function isPrivilegedRole(role: Role): boolean {
  return FOUR_EYES_ROLES.has(role);
}

/** Admin ou maintainer (global ou sur un dépôt), ou membre d'un groupe de secours ; désactivé ou non. */
export function isPrivilegedAccount(db: Db, accountId: string): boolean {
  if (isBreakGlassMember(db, accountId)) return true;
  return effectiveRoles(db, accountId).some((grant) => isPrivilegedRole(grant.role));
}

/** Rôles du compte avec leur groupe d'origine, local ou d'annuaire. */
export function accountRoles(db: Db, accountId: string): AccountRole[] {
  const bindings = accountGroups(db, accountId).flatMap((group) => listGroupRoles(db, group));
  return bindings.map(({ role, group, repoName }) => ({ role, group, repo: repoName }));
}
