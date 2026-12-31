import { findRepository, listRepositories } from '#db/repos/repositories.js';
import type { ApiAccess, ApiAccessOptions } from './api-access.types.js';
import { authenticateApiToken, tokenCan } from './api-tokens.js';

// Contrôle d'accès de l'API pour la couche HTTP : le jeton, le compte, ses groupes et la portée sont
// relus en base à chaque requête (invariant 7, A2). Le dépôt visé est résolu ici, par son nom exact.

export function createApiAccess(options: ApiAccessOptions): ApiAccess {
  const { db, clock, maxDirectoryStalenessMs } = options;
  return {
    authenticate(authorization) {
      return authenticateApiToken(db, authorization, { now: clock.now().getTime(), maxDirectoryStalenessMs });
    },
    allows(principal, permission, repoName) {
      if (repoName === null) return tokenCan(db, principal, permission, null);
      const repo = findRepository(db, repoName);
      if (repo === undefined) return false;
      return tokenCan(db, principal, permission, { id: repo.id, name: repo.name });
    },
    allowsSomewhere(principal, permission) {
      if (tokenCan(db, principal, permission, null)) return true;
      return listRepositories(db).some((repo) => tokenCan(db, principal, permission, { id: repo.id, name: repo.name }));
    },
  };
}
