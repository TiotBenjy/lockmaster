import { generateApiToken, hashToken, tokenHashesEqual } from '#crypto/tokens.js';
import type { Db } from '#db/connection.js';
import { findAccountByUsername } from '#db/repos/accounts.js';
import {
  findApiTokenByHash,
  findApiTokenById,
  insertApiToken,
  revokeApiToken,
  touchApiToken,
} from '#db/repos/api-tokens.js';
import type { ApiTokenOwner } from '#db/repos/api-tokens.types.js';
import { effectiveRoles, isBreakGlassMember } from '#db/repos/groups.js';
import { findRepository } from '#db/repos/repositories.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type {
  ApiPrincipal,
  CreateApiTokenDeps,
  CreateApiTokenInput,
  CreatedApiToken,
  TokenAdministrationDeps,
  TokenAuthenticationOptions,
} from './api-tokens.types.js';
import type { Permission } from './permissions.js';
import { parseScope, rolesAllow, scopesAllow } from './scope.js';
import type { ResourceRepo } from './scope.types.js';

// Jetons d'API (docs/02 §3.3 et §3.5) : 32 octets aléatoires préfixés `lkm_`, stockés en SHA-256,
// expiration obligatoire (au plus un an), portées explicites. Les droits d'un jeton sont
// l'INTERSECTION de ses portées et des rôles de son propriétaire relus en base à chaque requête (A2) :
// un propriétaire désactivé ou rétrogradé perd aussitôt ses jetons. Refus par défaut.

const MAX_LIFETIME_MS = 366 * 86_400_000;
const MAX_SCOPES = 64;
/** `lkm_` suivi de 32 octets en base64url sans remplissage (43 caractères). */
const TOKEN_FORMAT = /^lkm_[A-Za-z0-9_-]{43}$/;
const TOKEN_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;
const BEARER = 'Bearer ';
const TOUCH_INTERVAL_MS = 60_000;

function invalid(reason: string): LockmasterError {
  return new LockmasterError('TOKEN_INVALID', `jeton d'API : ${reason}`);
}

function checkLifetime(lifetimeMs: number): void {
  const isValid = Number.isSafeInteger(lifetimeMs) && lifetimeMs > 0 && lifetimeMs <= MAX_LIFETIME_MS;
  if (!isValid) throw invalid('expiration obligatoire, au plus un an');
}

function checkScopes(t: Tx, scopes: readonly string[]): void {
  if (scopes.length === 0 || scopes.length > MAX_SCOPES) throw invalid('entre 1 et 64 portées');
  for (const text of scopes) {
    const scope = parseScope(text);
    if (scope === null) throw invalid(`portée non conforme : ${JSON.stringify(text.slice(0, 64))}`);
    if (scope.repoName !== null && findRepository(t, scope.repoName) === undefined) {
      throw invalid(`dépôt inconnu : ${scope.repoName}`);
    }
  }
}

/** Crée un jeton et son entrée d'audit dans la transaction `t` ; la valeur n'est rendue qu'ici. */
export function createApiToken(t: Tx, deps: CreateApiTokenDeps, input: CreateApiTokenInput): CreatedApiToken {
  if (!TOKEN_NAME.test(input.name)) throw invalid('nom non conforme');
  checkLifetime(input.lifetimeMs);
  checkScopes(t, input.scopes);
  const account = findAccountByUsername(t, input.username);
  if (account === undefined || account.disabled !== 0) throw invalid('compte inconnu ou désactivé');
  // Un compte de secours n'a pas de jeton : son usage exige le second facteur et lève une alerte à
  // chaque connexion (ADR-0010 §4), ce qu'un jeton volé dans une CI contournerait pendant un an.
  if (isBreakGlassMember(t, account.id)) {
    throw new LockmasterError('TOKEN_BREAK_GLASS', "jeton d'API refusé pour un compte de secours");
  }

  const generated = generateApiToken();
  const now = deps.clock.now().getTime();
  const id = deps.newId();
  const expiresAt = now + input.lifetimeMs;
  const scopes = [...input.scopes];
  insertApiToken(t, {
    id,
    tokenHash: generated.hash,
    prefix: generated.prefix,
    name: input.name,
    userId: account.id,
    scopes,
    createdAt: now,
    expiresAt,
  });
  deps.recorder.record(t, {
    at: now,
    actor: deps.actor,
    ip: deps.ip ?? null,
    action: 'token.create',
    target: id,
    // Ni la valeur ni son début visible : l'audit garde l'identifiant du jeton (cible de l'entrée).
    details: { user: account.id, scopes, expiresAt },
  });
  return { id, token: generated.token, prefix: generated.prefix, expiresAt };
}

/** Un compte d'annuaire n'est reconnu que si ses appartenances ont été synchronisées récemment. */
function directoryMembershipFresh(owner: ApiTokenOwner, options: TokenAuthenticationOptions): boolean {
  if (owner.authSource !== 'directory') return true;
  if (owner.directorySyncedAt === null) return false;
  return options.now - owner.directorySyncedAt <= options.maxDirectoryStalenessMs;
}

function isLive(owner: ApiTokenOwner, now: number): boolean {
  if (owner.revokedAt !== null) return false;
  if (owner.expiresAt <= now) return false;
  return !owner.disabled;
}

function tokenUsable(owner: ApiTokenOwner, options: TokenAuthenticationOptions): boolean {
  return isLive(owner, options.now) && directoryMembershipFresh(owner, options);
}

/**
 * Relit, dans la transaction d'une écriture, un jeton que la requête a déjà authentifié ; null s'il ne vaut plus rien.
 * La fraîcheur de l'annuaire, vérifiée à l'authentification, ne se joue pas à la durée d'une requête.
 */
export function reloadApiToken(db: Db, tokenId: string, now: number): ApiPrincipal | null {
  const owner = findApiTokenById(db, tokenId);
  if (owner === undefined || !isLive(owner, now)) return null;
  if (isBreakGlassMember(db, owner.userId)) return null;
  return { kind: 'token', tokenId, userId: owner.userId, scopes: owner.scopes };
}

/**
 * Principal d'un en-tête `Authorization: Bearer lkm_...`, ou null. Ne lève jamais pour une valeur
 * fournie par le client : toute anomalie vaut absence d'identifiants (401).
 */
export function authenticateApiToken(
  db: Db,
  header: string | undefined,
  options: TokenAuthenticationOptions,
): ApiPrincipal | null {
  if (header === undefined || !header.startsWith(BEARER)) return null;
  const token = header.slice(BEARER.length);
  if (!TOKEN_FORMAT.test(token)) return null;

  const hash = hashToken(token);
  const owner = findApiTokenByHash(db, hash);
  if (owner === undefined) return null;
  // La recherche par index a déjà trouvé l'empreinte ; la comparaison en temps constant reste la règle.
  if (!tokenHashesEqual(owner.tokenHash, hash)) return null;
  if (!tokenUsable(owner, options)) return null;
  // Relu à chaque requête : un compte entré dans un groupe de secours après la création du jeton le perd.
  if (isBreakGlassMember(db, owner.userId)) return null;

  // Au plus une écriture par minute et par jeton : SQLite n'a qu'un écrivain à la fois.
  const lastUseIsStale = owner.lastUsedAt === null || options.now - owner.lastUsedAt >= TOUCH_INTERVAL_MS;
  if (lastUseIsStale) touchApiToken(db, owner.tokenId, options.now);
  return { kind: 'token', tokenId: owner.tokenId, userId: owner.userId, scopes: owner.scopes };
}

/** Révoque un jeton avec son entrée d'audit dans la transaction `t`. */
export function revokeToken(t: Tx, deps: TokenAdministrationDeps, tokenId: string): void {
  const now = deps.clock.now().getTime();
  if (!revokeApiToken(t, tokenId, now)) throw invalid('inconnu ou déjà révoqué');
  deps.recorder.record(t, {
    at: now,
    actor: deps.actor,
    ip: deps.ip ?? null,
    action: 'token.revoke',
    target: tokenId,
    details: {},
  });
}

/**
 * Intersection des portées du jeton et des rôles du propriétaire, relus en base. `repo` doit venir d'une
 * seule ligne `repository` lue par le serveur (identifiant et nom cohérents) : la portée compare le nom,
 * le rôle l'identifiant.
 */
export function tokenCan(db: Db, principal: ApiPrincipal, permission: Permission, repo: ResourceRepo): boolean {
  const repoName = repo === null ? null : repo.name;
  const repoId = repo === null ? null : repo.id;
  if (!scopesAllow(principal.scopes, permission, repoName)) return false;
  return rolesAllow(effectiveRoles(db, principal.userId), permission, repoId);
}
