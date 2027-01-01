import { z } from 'zod';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { ApiTokenOwner, ApiTokenSummary, NewApiToken } from './api-tokens.types.js';

// Jetons d'API (docs/05 api_token, invariant 6) : seule l'empreinte SHA-256 est stockée, avec le début
// visible du jeton, ses portées et une expiration obligatoire.

const scopesSchema = z.array(z.string().max(128)).max(64);

export function insertApiToken(t: Tx, token: NewApiToken): void {
  const row = {
    id: token.id,
    token_hash: token.tokenHash,
    prefix: token.prefix,
    name: token.name,
    user_id: token.userId,
    scopes: JSON.stringify(token.scopes),
    created_at: token.createdAt,
    expires_at: token.expiresAt,
    last_used_at: null,
    revoked_at: null,
  };
  run(t, qb.insertInto('api_token').values(row));
}

/** Portées illisibles : aucune (refus par défaut). */
function readScopes(text: string): string[] {
  try {
    const parsed = scopesSchema.safeParse(JSON.parse(text));
    if (parsed.success) return parsed.data;
    return [];
  } catch {
    return [];
  }
}

const tokenOwners = qb
  .selectFrom('api_token')
  .innerJoin('account', 'account.id', 'api_token.user_id')
  .select([
    'api_token.id as tokenId',
    'api_token.token_hash as tokenHash',
    'api_token.scopes as scopes',
    'api_token.expires_at as expiresAt',
    'api_token.revoked_at as revokedAt',
    'api_token.last_used_at as lastUsedAt',
    'account.id as userId',
    'account.auth_source as authSource',
    'account.disabled as disabled',
    'account.directory_synced_at as directorySyncedAt',
  ]);

function findTokenOwnerBy(db: Db, column: 'api_token.token_hash' | 'api_token.id', value: string) {
  const row = first(db, tokenOwners.where(column, '=', value));
  if (row === undefined) return undefined;
  return { ...row, scopes: readScopes(row.scopes), disabled: row.disabled !== 0 };
}

/** Jeton et propriétaire, par empreinte (index unique) ; undefined si inconnu. */
export function findApiTokenByHash(db: Db, tokenHash: string): ApiTokenOwner | undefined {
  return findTokenOwnerBy(db, 'api_token.token_hash', tokenHash);
}

/** Même lecture par identifiant, pour relire un jeton déjà authentifié. */
export function findApiTokenById(db: Db, tokenId: string): ApiTokenOwner | undefined {
  return findTokenOwnerBy(db, 'api_token.id', tokenId);
}

/** Compte propriétaire d'un jeton, par identifiant ; undefined si le jeton est inconnu. */
export function findApiTokenOwner(db: Db, tokenId: string): string | undefined {
  return first(db, qb.selectFrom('api_token').select('user_id').where('id', '=', tokenId))?.user_id;
}

export function touchApiToken(db: Db, tokenId: string, at: number): void {
  run(db, qb.updateTable('api_token').set({ last_used_at: at }).where('id', '=', tokenId));
}

/** Jetons, du plus récent au plus ancien ; ceux d'un seul compte si `username` est donné. */
export function listApiTokens(db: Db, username?: string): ApiTokenSummary[] {
  let query = qb
    .selectFrom('api_token')
    .innerJoin('account', 'account.id', 'api_token.user_id')
    .select([
      'api_token.id as id',
      'api_token.prefix as prefix',
      'api_token.name as name',
      'account.username as username',
      'api_token.scopes as scopes',
      'api_token.created_at as createdAt',
      'api_token.expires_at as expiresAt',
      'api_token.last_used_at as lastUsedAt',
      'api_token.revoked_at as revokedAt',
    ])
    .orderBy('api_token.created_at', 'desc')
    .orderBy('api_token.id', 'desc');
  if (username !== undefined) query = query.where('account.username', '=', username);
  return all(db, query).map((row) => ({ ...row, scopes: readScopes(row.scopes) }));
}

/** Révoque tous les jetons encore actifs du compte ; rend leur nombre. */
export function revokeApiTokensOf(t: Tx, userId: string, at: number): number {
  const query = qb
    .updateTable('api_token')
    .set({ revoked_at: at })
    .where('user_id', '=', userId)
    .where('revoked_at', 'is', null);
  return run(t, query).changes;
}

/** Révoque un jeton encore actif ; rend faux s'il est inconnu ou déjà révoqué. */
export function revokeApiToken(t: Tx, tokenId: string, at: number): boolean {
  const query = qb
    .updateTable('api_token')
    .set({ revoked_at: at })
    .where('id', '=', tokenId)
    .where('revoked_at', 'is', null);
  return run(t, query).changes === 1;
}
