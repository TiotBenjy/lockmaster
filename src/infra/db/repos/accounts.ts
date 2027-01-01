import type { PasswordHash } from '#crypto/password.js';
import type { Db } from '../connection.js';
import { first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { LoginAccount, LoginCounter } from './accounts.types.js';

// Comptes (docs/05). Les droits ne sont jamais portés par le compte : ils viennent de ses groupes
// (src/infra/db/repos/groups.ts, ADR-0010).

export interface NewLocalAccount {
  id: string;
  username: string;
  /** Empreinte de PasswordHasher, jamais un mot de passe en clair (le typage l'impose). */
  passwordHash: PasswordHash;
  now: number;
}

export function createLocalAccount(db: Db, account: NewLocalAccount): void {
  run(
    db,
    qb.insertInto('account').values({
      id: account.id,
      username: account.username,
      password_hash: account.passwordHash,
      auth_source: 'local',
      directory_connector: null,
      directory_subject: null,
      totp_secret_enc: null,
      totp_last_step: null,
      locked_until: null,
      created_at: account.now,
      last_login_at: null,
      directory_synced_at: null,
      elevated_at: null,
    }),
  );
}

/** Vrai si le compte existe et n'est pas désactivé localement (auteur d'une décision humaine). */
export function isActiveAccount(db: Db, id: string): boolean {
  const row = first(db, qb.selectFrom('account').select('disabled').where('id', '=', id));
  return row !== undefined && row.disabled === 0;
}

/** Compte visé par une connexion ; recherche insensible à la casse, comme findAccountByUsername. */
export function findLoginAccount(db: Db, username: string): LoginAccount | undefined {
  const query = qb
    .selectFrom('account')
    .select([
      'id',
      'auth_source as authSource',
      'password_hash as passwordHash',
      'totp_enabled as totpEnabled',
      'disabled',
      'failed_logins as failedLogins',
      'locked_until as lockedUntil',
    ])
    .where('username', '=', username);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return { ...row, totpEnabled: row.totpEnabled !== 0, disabled: row.disabled !== 0 };
}

export function setLoginCounter(t: Tx, id: string, { failedLogins, lockedUntil }: LoginCounter): void {
  const values = { failed_logins: failedLogins, locked_until: lockedUntil };
  run(t, qb.updateTable('account').set(values).where('id', '=', id));
}

/** Connexion complète : compteur d'échecs et verrouillage effacés, date de connexion notée. */
export function completeLogin(t: Tx, id: string, now: number): void {
  setLoginCounter(t, id, { failedLogins: 0, lockedUntil: null });
  run(t, qb.updateTable('account').set({ last_login_at: now }).where('id', '=', id));
}

export function updatePasswordHash(t: Tx, id: string, passwordHash: PasswordHash): void {
  run(t, qb.updateTable('account').set({ password_hash: passwordHash }).where('id', '=', id));
}

/** Recherche insensible à la casse (colonne COLLATE NOCASE). */
export function findAccountByUsername(db: Db, username: string) {
  return first(
    db,
    qb
      .selectFrom('account')
      .select(['id', 'username', 'auth_source', 'disabled', 'totp_enabled', 'created_at'])
      .where('username', '=', username),
  );
}
