import type { Db } from '#db/connection.js';
import { listApiTokens } from '#db/repos/api-tokens.js';
import type { ApiTokenSummary } from '#db/repos/api-tokens.types.js';
import { effectiveRoles } from '#db/repos/groups.js';
import { findRepository } from '#db/repos/repositories.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createApiToken, revokeToken } from '../api-tokens.js';
import type { CreatedApiToken } from '../api-tokens.types.js';
import { parseScope, rolesAllow } from '../scope.js';
import type { RoleGrant } from '../scope.types.js';
import { requireAccount } from './access-change.js';
import type { IdentityCaller, IdentityDeps, OwnTokenInput } from './identity.types.js';
import { stepOf } from './identity-audit.js';
import { requireAdminTokenOrHost, requireSession } from './session-guard.js';

// Jetons d'API depuis l'application (SEC-08) : chacun crée les siens, depuis une session seulement ; un admin voit et
// révoque ceux des autres, sans pouvoir en créer pour eux. Les droits d'un jeton restent l'intersection de ses
// portées et des rôles du compte à chaque requête (api-tokens.ts).

export function accountTokens(db: Db, accountId: string): ApiTokenSummary[] {
  return listApiTokens(db, requireAccount(db, accountId).username);
}

/** Même réponse pour un jeton inconnu et pour celui d'un autre compte (SEC-11). */
function revokeTokenOf(t: Tx, deps: IdentityDeps, caller: IdentityCaller, accountId: string, tokenId: string): void {
  const token = accountTokens(t, accountId).find((candidate) => candidate.id === tokenId);
  if (token === undefined) throw new LockmasterError('TOKEN_NOT_FOUND', 'jeton inconnu');
  if (token.revokedAt !== null) throw new LockmasterError('TOKEN_REVOKED', 'jeton déjà révoqué');
  const { actor, ip } = stepOf(t, deps, caller);
  revokeToken(t, { recorder: deps.recorder, clock: deps.clock, actor, ip }, tokenId);
}

export function revokeAccountToken(
  deps: IdentityDeps,
  caller: IdentityCaller,
  accountId: string,
  tokenId: string,
): void {
  tx(deps.db, (t) => {
    requireAdminTokenOrHost(t, deps, caller);
    revokeTokenOf(t, deps, caller, accountId, tokenId);
  });
}

export function ownTokens(deps: IdentityDeps, caller: IdentityCaller): ApiTokenSummary[] {
  return tx(deps.db, (t) => accountTokens(t, requireSession(t, deps, caller).accountId));
}

/** Le compte a aujourd'hui cette permission, sur ce dépôt ou, pour une portée sans dépôt, quelque part. */
function holdsScope(t: Tx, grants: readonly RoleGrant[], text: string): boolean {
  const scope = parseScope(text);
  // Portée illisible : createApiToken la refuse avec sa propre erreur. Un dépôt inconnu est refusé ci-dessous comme
  // un dépôt interdit (SEC-11).
  if (scope === null) return true;
  if (scope.repoName === null) return grants.some((grant) => rolesAllow(grants, scope.permission, grant.repoId));
  const repo = findRepository(t, scope.repoName);
  return repo !== undefined && rolesAllow(grants, scope.permission, repo.id);
}

export function createOwnToken(deps: IdentityDeps, caller: IdentityCaller, input: OwnTokenInput): CreatedApiToken {
  return tx(deps.db, (t) => {
    const { accountId } = requireSession(t, deps, caller);
    const grants = effectiveRoles(t, accountId);
    // Une portée en avance sur les droits dormirait jusqu'à une élévation, sans que personne ne s'en souvienne.
    if (!input.scopes.every((scope) => holdsScope(t, grants, scope))) {
      throw new LockmasterError('TOKEN_SCOPE_DENIED', 'portée que le compte ne détient pas');
    }
    const { actor, ip } = stepOf(t, deps, caller);
    const { username } = requireAccount(t, accountId);
    const administration = { recorder: deps.recorder, clock: deps.clock, newId: deps.newId, actor, ip };
    return createApiToken(t, administration, { ...input, username });
  });
}

export function revokeOwnToken(deps: IdentityDeps, caller: IdentityCaller, tokenId: string): void {
  tx(deps.db, (t) => {
    const { accountId } = requireSession(t, deps, caller);
    revokeTokenOf(t, deps, caller, accountId, tokenId);
  });
}
