import { effectiveRoles } from '#db/repos/groups.js';
import { findRepository, listRepositories } from '#db/repos/repositories.js';
import { accountStanding } from './account-standing.js';
import { rolesAllow } from './scope.js';
import { authenticateSession } from './sessions.js';
import type { WebAccess, WebAccessOptions } from './web-access.types.js';

// Contrôle d'accès de l'interface web : la session, le compte, ses groupes et le dépôt visé sont relus en base
// à chaque requête (invariant 7, A2). Une session dont le second facteur est attendu n'a aucune permission
// (SEC-10), y compris pour un service qui appellerait `allows` sans passer par src/http/authorize.ts.

export function createWebAccess(options: WebAccessOptions): WebAccess {
  const { db, clock, sessions, mfaRequiredRoles } = options;
  return {
    authenticate(cookieHeader) {
      const session = authenticateSession(db, cookieHeader, sessions, clock.now().getTime());
      if (session === null) return null;
      const { id, userId, authSource, totpEnabled, mfaPassed, csrfToken } = session;
      const standing = accountStanding(db, { id: userId, authSource, totpEnabled }, mfaRequiredRoles);
      return {
        kind: 'session',
        userId,
        sessionId: id,
        csrfToken,
        mfaPending: standing.mfaRequired && !mfaPassed,
        emergencyAccess: standing.emergencyAccess,
      };
    },
    allows(principal, permission, repoName) {
      if (principal.mfaPending) return false;
      const roles = effectiveRoles(db, principal.userId);
      if (repoName === null) return rolesAllow(roles, permission, null);
      const repo = findRepository(db, repoName);
      if (repo === undefined) return false;
      return rolesAllow(roles, permission, repo.id);
    },
    allowsSomewhere(principal, permission) {
      if (principal.mfaPending) return false;
      const roles = effectiveRoles(db, principal.userId);
      if (rolesAllow(roles, permission, null)) return true;
      return listRepositories(db).some((repo) => rolesAllow(roles, permission, repo.id));
    },
  } satisfies WebAccess;
}
