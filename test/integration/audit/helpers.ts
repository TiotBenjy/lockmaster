import { SqliteAuditLog } from '../../../src/audit/sqlite-audit-log.js';
import type { AuditEventInput, AuditRecord } from '../../../src/audit/types.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { insertSigningKey } from '../../../src/db/repos/signing-keys.js';
import { tx } from '../../../src/db/tx.js';
import { checkpointPayload } from '../../../src/domain/audit.js';
import { FakeCheckpointKey } from '../../fakes/checkpoint-verifier.js';

// Chaîne d'audit de test sur une base migrée, points de contrôle signés par une clé simulée
// (test/fakes/checkpoint-verifier.ts). Les altérations passent par du SQL direct, triggers retirés,
// comme le ferait un attaquant qui a accès au fichier de la base.

export const NOW = 1_800_000_000_000;
export const AUDIT_KEY_ID = 'KAUDITTEST';

export const event = (overrides: Partial<AuditEventInput> = {}): AuditEventInput => ({
  at: NOW,
  actor: 'system',
  ip: null,
  action: 'test.event',
  target: null,
  details: {},
  ...overrides,
});

export class AuditFixture {
  readonly db: Db;
  readonly log: SqliteAuditLog;
  readonly key = new FakeCheckpointKey('d'.repeat(40));

  constructor(path = ':memory:') {
    this.db = openDatabase(path, { create: true });
    migrateDatabase(this.db, NOW);
    this.log = new SqliteAuditLog(this.db);
    tx(this.db, (t) =>
      insertSigningKey(t, {
        id: AUDIT_KEY_ID,
        kind: 'openpgp',
        purpose: 'audit',
        repoId: null,
        fingerprint: this.key.fingerprint,
        publicKey: this.key.publicKey,
        state: 'active',
        createdAt: NOW,
        expiresAt: null,
      }),
    );
  }

  /** Ajoute `count` entrées (chacune dans sa transaction) ; rend la dernière. */
  record(count: number, overrides: Partial<AuditEventInput> = {}): AuditRecord[] {
    return Array.from({ length: count }, (_, index) =>
      tx(this.db, (t) => this.log.record(t, event({ at: NOW + index, ...overrides }))),
    );
  }

  /** Point de contrôle de l'entrée `seq`, horodaté `at`, signé à la date `signedAt` (par défaut `at`). */
  checkpoint(seq: number, at = NOW + seq, signedAt = at): void {
    const row = this.db.prepare('SELECT hash FROM audit_event WHERE seq = ?').get(seq) as { hash: string };
    const signature = this.key.signSync(checkpointPayload({ seq, hash: row.hash, at }), new Date(signedAt));
    tx(this.db, (t) => this.log.append(t, { seq, hash: row.hash, at, signature, keyId: AUDIT_KEY_ID }));
  }

  /** Purge conforme (docs/05) : entrées de numéro au plus `upTo`, de la plus ancienne. */
  purge(upTo: number): void {
    this.sql("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)");
    this.db.prepare('DELETE FROM audit_event WHERE seq <= ?').run(upTo);
    this.sql("DELETE FROM setting WHERE key = 'audit.purge_in_progress'");
  }

  /** Retire les triggers d'ajout seul : accès direct au fichier de la base. */
  dropTriggers(): void {
    for (const name of [
      'audit_no_update',
      'audit_no_delete',
      'audit_event_chain',
      'audit_event_purge',
      'audit_checkpoint_chain',
      'audit_checkpoint_no_update',
      'audit_checkpoint_no_delete',
    ]) {
      this.sql(`DROP TRIGGER ${name}`);
    }
  }

  sql(statement: string, ...params: unknown[]): void {
    this.db.prepare(statement).run(...params);
  }

  hashOf(seq: number): string {
    return (this.db.prepare('SELECT hash FROM audit_event WHERE seq = ?').get(seq) as { hash: string }).hash;
  }

  close(): void {
    this.db.close();
  }
}
