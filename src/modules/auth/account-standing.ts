import type { Db } from '#db/connection.js';
import { effectiveRoles, isBreakGlassMember } from '#db/repos/groups.js';
import type { Role } from '#db/schema.js';
import type { AccountStanding, StandingAccount } from './account-standing.types.js';

// Ce que les rôles d'un compte imposent à sa connexion (ADR-0010 §4 et §5), relu en base à chaque appel. Un
// membre d'un groupe de secours est toujours soumis au second facteur, même si `security.mfa_required_roles`
// est vide : aucun réglage ne l'en dispense.

const PRIVILEGED_ROLES: ReadonlySet<Role> = new Set(['admin', 'maintainer']);

export function accountStanding(db: Db, account: StandingAccount, mfaRequiredRoles: readonly Role[]): AccountStanding {
  const roles = effectiveRoles(db, account.id).map((grant) => grant.role);
  const isBreakGlass = isBreakGlassMember(db, account.id);
  const holdsMfaRole = roles.some((role) => mfaRequiredRoles.includes(role));
  const isPrivileged = isBreakGlass || roles.some((role) => PRIVILEGED_ROLES.has(role));
  return {
    mfaRequired: account.totpEnabled || isBreakGlass || holdsMfaRole,
    emergencyAccess: account.authSource === 'local' && isPrivileged,
  };
}
