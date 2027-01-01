import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { NewSession, SessionLiveness, SessionSummary, StoredSession } from './sessions.types.js';

// Sessions de l'interface web (docs/05 session, invariant 6) : l'identifiant et le jeton CSRF ne sont stockés
// que sous forme d'empreintes SHA-256.

export function insertSession(t: Tx, session: NewSession): void {
  const row = {
    id_hash: session.idHash,
    user_id: session.userId,
    csrf_token: session.csrfHash,
    mfa_passed: session.mfaMethod === null ? (0 as const) : (1 as const),
    mfa_method: session.mfaMethod,
    created_at: session.createdAt,
    last_seen_at: session.createdAt,
    expires_at: session.expiresAt,
    ip: session.ip,
    user_agent: session.userAgent,
  };
  run(t, qb.insertInto('session').values(row));
}

/** Session et compte, par empreinte (clé primaire) ; undefined si elle est inconnue. */
export function findSession(db: Db, idHash: string): StoredSession | undefined {
  const query = qb
    .selectFrom('session')
    .innerJoin('account', 'account.id', 'session.user_id')
    .select([
      'session.id_hash as idHash',
      'session.csrf_token as csrfHash',
      'session.mfa_passed as mfaPassed',
      'session.last_seen_at as lastSeenAt',
      'session.expires_at as expiresAt',
      'account.id as userId',
      'account.auth_source as authSource',
      'account.disabled as disabled',
      'account.totp_enabled as totpEnabled',
    ])
    .where('session.id_hash', '=', idHash);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return {
    ...row,
    mfaPassed: row.mfaPassed === 1,
    disabled: row.disabled !== 0,
    totpEnabled: row.totpEnabled !== 0,
  };
}

export function touchSession(db: Db, idHash: string, at: number): void {
  run(db, qb.updateTable('session').set({ last_seen_at: at }).where('id_hash', '=', idHash));
}

/** Sessions vivantes du compte, de la plus récemment utilisée à la plus ancienne. */
export function listAccountSessions(db: Db, userId: string, liveness: SessionLiveness): SessionSummary[] {
  const query = qb
    .selectFrom('session')
    .select([
      'id_hash as id',
      'created_at as createdAt',
      'last_seen_at as lastSeenAt',
      'expires_at as expiresAt',
      'ip',
      'user_agent as userAgent',
      'mfa_passed as mfaPassed',
    ])
    .where('user_id', '=', userId)
    .where('expires_at', '>', liveness.now)
    .where('last_seen_at', '>', liveness.idleSince)
    .orderBy('last_seen_at', 'desc')
    .orderBy('id_hash');
  return all(db, query).map((row) => ({ ...row, mfaPassed: row.mfaPassed === 1 }));
}

/** Supprime une session de ce compte ; rend faux si le compte n'a pas cette session. */
export function deleteSession(t: Tx, session: { id: string; userId: string }): boolean {
  const query = qb.deleteFrom('session').where('id_hash', '=', session.id).where('user_id', '=', session.userId);
  return run(t, query).changes === 1;
}

/** Supprime toutes les sessions du compte ; rend leur nombre. */
export function deleteAccountSessions(t: Tx, userId: string): number {
  return run(t, qb.deleteFrom('session').where('user_id', '=', userId)).changes;
}

/** Supprime les sessions qui ne sont plus vivantes ; rend leur nombre. */
export function deleteExpiredSessions(t: Tx, liveness: SessionLiveness): number {
  const query = qb
    .deleteFrom('session')
    .where((eb) => eb.or([eb('expires_at', '<=', liveness.now), eb('last_seen_at', '<=', liveness.idleSince)]));
  return run(t, query).changes;
}
