import type { PasswordHash } from '#crypto/password.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { AccountPage, AccountRecord, AccountSecurityState, LoginAccount, LoginCounter } from './accounts.types.js';

// Comptes (docs/05). Les droits ne sont jamais portés par le compte : ils viennent de ses groupes
// (src/infra/db/repos/groups.ts, ADR-0010).

export interface NewLocalAccount {
  id: string;
  username: string;
  /** Empreinte de PasswordHasher, jamais un mot de passe en clair (le typage l'impose). */
  passwordHash: PasswordHash;
  now: number;
  /** Identifiant d'un compte, ou `cli:<utilisateur>`. */
  createdBy?: string;
  /** Admin qui connaît ce premier mot de passe ; absent : posé sur l'hôte. */
  passwordSetBy?: string | null;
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
      created_by: account.createdBy ?? null,
      password_set_by: account.passwordSetBy ?? null,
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

/** Nouvelle empreinte seule : un recalcul à la connexion ne dit rien de qui connaît le mot de passe. */
export function updatePasswordHash(t: Tx, id: string, passwordHash: PasswordHash): void {
  run(t, qb.updateTable('account').set({ password_hash: passwordHash }).where('id', '=', id));
}

/** Admin qui peut ouvrir le compte (mot de passe ou adresse choisis par lui) ; null : le titulaire ou l'hôte. */
export function setPasswordSetBy(t: Tx, id: string, adminId: string | null): void {
  run(t, qb.updateTable('account').set({ password_set_by: adminId }).where('id', '=', id));
}

const accountRecords = qb
  .selectFrom('account')
  .select([
    'id',
    'username',
    'display_name as displayName',
    'email',
    'auth_source as authSource',
    'disabled',
    'totp_enabled as totpEnabled',
    'locked_until as lockedUntil',
    'created_at as createdAt',
    'last_login_at as lastLoginAt',
    'elevated_at as elevatedAt',
    'created_by as createdBy',
  ]);

export function findAccountById(db: Db, id: string): AccountRecord | undefined {
  const row = first(db, accountRecords.where('id', '=', id));
  if (row === undefined) return undefined;
  return { ...row, disabled: row.disabled !== 0, totpEnabled: row.totpEnabled !== 0 };
}

export function listAccounts(db: Db, { after, limit }: AccountPage): AccountRecord[] {
  let query = accountRecords.orderBy('id').limit(limit);
  if (after !== undefined) query = query.where('id', '>', after);
  return all(db, query).map((row) => ({
    ...row,
    disabled: row.disabled !== 0,
    totpEnabled: row.totpEnabled !== 0,
  }));
}

export function accountSecurityState(db: Db, id: string): AccountSecurityState | undefined {
  const query = qb
    .selectFrom('account')
    .select(['id', 'username', 'email', 'password_hash as passwordHash', 'auth_source as authSource', 'disabled'])
    .select([
      'totp_enabled as totpEnabled',
      'totp_secret_enc as totpSecret',
      'password_set_by as passwordSetBy',
      'disabled_by_host as disabledByHost',
    ])
    .where('id', '=', id);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return {
    ...row,
    disabled: row.disabled !== 0,
    totpEnabled: row.totpEnabled !== 0,
    totpSecret: row.totpSecret?.toString('hex') ?? null,
    disabledByHost: row.disabledByHost !== 0,
  };
}

export function updateAccountProfile(t: Tx, id: string, profile: Pick<AccountRecord, 'displayName' | 'email'>): void {
  const values = { display_name: profile.displayName, email: profile.email };
  run(t, qb.updateTable('account').set(values).where('id', '=', id));
}

/** `byHost` : fait ou confirmé par la CLI, sur l'hôte. */
export function disableAccountRow(t: Tx, id: string, byHost: boolean): void {
  const values = { disabled: 1, disabled_by_host: byHost ? 1 : 0 } as const;
  run(t, qb.updateTable('account').set(values).where('id', '=', id));
}

export function enableAccountRow(t: Tx, id: string): void {
  run(t, qb.updateTable('account').set({ disabled: 0, disabled_by_host: 0 }).where('id', '=', id));
}

/** Dernière élévation de rôle (SEC-08) : ouvre la période pendant laquelle le compte ne décide de rien. */
export function markAccountElevated(t: Tx, id: string, at: number): void {
  run(t, qb.updateTable('account').set({ elevated_at: at }).where('id', '=', id));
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
