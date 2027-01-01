import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import type { AuditRecord } from '#audit/types.js';
import { openSession } from '#auth/sessions.js';
import type { NewSessionInput } from '#auth/sessions.types.js';
import { PasswordHasher } from '#crypto/password.js';
import { type Db, openDatabase } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import type { AccountTable, Role } from '#db/schema.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { FakeClock } from '#test/fakes/clock.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testPassword } from './secrets.js';

// Banc des tests de connexion et de session : base en mémoire migrée, horloge simulée, audit réel, comptes et
// rôles créés par les vrais accès à la base. Le hacheur a le coût minimal admis, pour des tests rapides.

export const MINUTE_MS = 60_000;
export const SESSION_POLICY = { idleTimeoutMs: 30 * MINUTE_MS, maxLifetimeMs: 12 * 60 * MINUTE_MS };

/** Cinq fils : au plus trois calculs simultanés, deux fils libres (src/infra/crypto/password.ts). */
export function fastHasher(maxQueue = 64): PasswordHasher {
  return new PasswordHasher({ threadPoolSize: 5, concurrency: 3, maxQueue, params: { N: 2 ** 10, r: 8, p: 1 } });
}

export interface TestAccount {
  id: string;
  username: string;
  password: string;
}

export class AuthBench {
  readonly db: Db;
  readonly clock = new FakeClock(new Date('2027-01-01T10:00:00Z'));
  readonly recorder: SqliteAuditLog;
  readonly passwords = fastHasher();
  readonly newId: () => string;

  constructor(seed: string) {
    this.db = openDatabase(':memory:', { create: true });
    migrateDatabase(this.db, this.now());
    this.recorder = new SqliteAuditLog(this.db);
    this.newId = createIdGenerator(this.clock, new FakeRandom(seed));
  }

  now(): number {
    return this.clock.now().getTime();
  }

  close(): void {
    this.db.close();
  }

  async addAccount(username: string): Promise<TestAccount> {
    const account = { id: this.newId(), username, password: testPassword() };
    const passwordHash = await this.passwords.hash(account.password);
    createLocalAccount(this.db, { id: account.id, username, passwordHash, now: this.now() });
    return account;
  }

  /** Transforme un compte en compte d'annuaire, sans mot de passe local. */
  moveToDirectory(accountId: string): void {
    this.db
      .prepare(
        `UPDATE account SET auth_source = 'directory', directory_connector = 'ad', directory_subject = id,
         password_hash = NULL WHERE id = ?`,
      )
      .run(accountId);
  }

  /** Met le compte dans un groupe local qui porte ce rôle, global ou limité à un dépôt. */
  grant(accountId: string, role: Role, repoId: string | null = null, breakGlass = false): void {
    const name = `groupe-${role}-${repoId ?? 'global'}-${breakGlass ? 'secours' : 'normal'}`;
    const now = this.now();
    const groupId = ensureLocalGroup(this.db, { id: this.newId(), name, breakGlass, now });
    addGroupMember(this.db, { groupId, accountId, addedBy: 'system', now });
    ensureGroupRole(this.db, { id: this.newId(), localGroupId: groupId, role, repoId, createdBy: 'system', now });
  }

  addRepository(id: string, name: string): void {
    this.db
      .prepare(
        `INSERT INTO repository (id, name, format, distro, origin_label, require_auth, created_at)
         VALUES (?, ?, 'deb', 'debian-12', ?, 0, ?)`,
      )
      .run(id, name, `lockmaster-${name}`, this.now());
  }

  /** Ouvre une session et rend l'en-tête Cookie du navigateur, avec l'identifiant public de la session. */
  openSession(userId: string, patch: Partial<NewSessionInput> = {}): { cookie: string; id: string } {
    const input: NewSessionInput = { userId, mfaMethod: null, ip: '192.0.2.10', userAgent: 'test', ...patch };
    const session = tx(this.db, (t) => openSession(t, SESSION_POLICY, input, this.now()));
    return { cookie: `__Host-lockmaster_session=${session.token}`, id: session.id };
  }

  account(
    id: string,
  ): Pick<AccountTable, 'locked_until' | 'password_hash' | 'last_login_at'> & { failed_logins: number } {
    return this.db
      .prepare('SELECT failed_logins, locked_until, password_hash, last_login_at FROM account WHERE id = ?')
      .get(id) as ReturnType<AuthBench['account']>;
  }

  sessionCount(): number {
    return (this.db.prepare('SELECT count(*) AS n FROM session').get() as { n: number }).n;
  }

  audit(): AuditRecord[] {
    return this.recorder.list({}, { afterSeq: 0, limit: 1000 });
  }

  auditActions(): string[] {
    return this.audit().map((record) => record.action);
  }
}
