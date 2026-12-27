import { z } from 'zod';
import type { Db } from '../connection.js';
import { first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { ApiTokenOwner, NewApiToken } from './api-tokens.types.js';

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

/** Jeton et propriétaire, par empreinte (index unique) ; undefined si inconnu. */
export function findApiTokenByHash(db: Db, tokenHash: string): ApiTokenOwner | undefined {
  const query = qb
    .selectFrom('api_token')
    .innerJoin('account', 'account.id', 'api_token.user_id')
    .select([
      'api_token.id as tokenId',
      'api_token.token_hash as tokenHash',
      'api_token.scopes as scopes',
      'api_token.expires_at as expiresAt',
      'api_token.revoked_at as revokedAt',
      'account.id as userId',
      'account.auth_source as authSource',
      'account.disabled as disabled',
      'account.directory_synced_at as directorySyncedAt',
    ])
    .where('api_token.token_hash', '=', tokenHash);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return { ...row, scopes: readScopes(row.scopes), disabled: row.disabled !== 0 };
}

export function touchApiToken(db: Db, tokenId: string, at: number): void {
  run(db, qb.updateTable('api_token').set({ last_used_at: at }).where('id', '=', tokenId));
}
