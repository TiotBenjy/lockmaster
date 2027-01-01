import type { Db } from '#db/connection.js';
import { effectiveRoles, isBreakGlassMember } from '#db/repos/groups.js';
import type { Role } from '#db/schema.js';
import type { AccountStanding, StandingAccount } from './account-standing.types.js';

// Ce que les rôles d'un compte imposent à sa connexion (ADR-0010 §4 et §5), relu en base à chaque appel. Le
// second facteur est toujours exigé des rôles admin et maintainer et des membres d'un groupe de secours :
// `security.mfa_required_roles` peut y ajouter des rôles, aucun réglage n'en retire.

const PRIVILEGED_ROLES: readonly Role[] = ['admin', 'maintainer'];

/** Rôles à second facteur obligatoire que la configuration omet, sans effet : à signaler à l'exploitant. */
export function missingMfaRoles(mfaRequiredRoles: readonly Role[]): Role[] {
  return PRIVILEGED_ROLES.filter((role) => !mfaRequiredRoles.includes(role));
}

export function accountStanding(db: Db, account: StandingAccount, mfaRequiredRoles: readonly Role[]): AccountStanding {
  const roles = effectiveRoles(db, account.id).map((grant) => grant.role);
  const isBreakGlass = isBreakGlassMember(db, account.id);
  const holdsConfiguredRole = roles.some((role) => mfaRequiredRoles.includes(role));
  const isPrivileged = isBreakGlass || roles.some((role) => PRIVILEGED_ROLES.includes(role));
  return {
    mfaRequired: account.totpEnabled || isPrivileged || holdsConfiguredRole,
    emergencyAccess: account.authSource === 'local' && isPrivileged,
  };
}
