import { afterEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '../../../src/audit/sqlite-audit-log.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { insertSigningKey } from '../../../src/db/repos/signing-keys.js';
import { tx } from '../../../src/db/tx.js';
import { CONTRACT_AUDIT_KEY_ID, describeAuditRecorderContract } from '../../contracts/audit-recorder.contract.js';

// Audit chaîné en SQLite (docs/05 audit_event, invariant 9, SEC-21) : même contrat que le faux, sur une
// base migrée réelle dont les triggers de 0002_audit_chain sont actifs.

const NOW = 1_800_000_000_000;
const opened: Db[] = [];
afterEach(() => {
  for (const db of opened.splice(0)) db.close();
});

function migratedDb(): Db {
  const db = openDatabase(':memory:', { create: true });
  opened.push(db);
  migrateDatabase(db, NOW);
  tx(db, (t) =>
    insertSigningKey(t, {
      id: CONTRACT_AUDIT_KEY_ID,
      kind: 'openpgp',
      purpose: 'audit',
      repoId: null,
      fingerprint: 'c'.repeat(40),
      publicKey: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n-----END PGP PUBLIC KEY BLOCK-----\n',
      state: 'active',
      createdAt: NOW,
      expiresAt: null,
    }),
  );
  return db;
}

describeAuditRecorderContract(() => {
  const db = migratedDb();
  const audit = new SqliteAuditLog(db);
  return { recorder: audit, reader: audit, checkpoints: audit, transaction: (fn) => tx(db, fn) };
});

function codeOf(fn: () => unknown): string {
  try {
    fn();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const event = { at: NOW, actor: 'system', ip: null, action: 'system.init', target: null, details: {} };

describe('SqliteAuditLog', () => {
  it("refuse le Tx d'une autre base (AUDIT_NO_TX)", () => {
    const audit = new SqliteAuditLog(migratedDb());
    const other = migratedDb();
    expect(codeOf(() => tx(other, (t) => audit.record(t, event)))).toBe('AUDIT_NO_TX');
  });

  it('reprend après le dernier point de contrôle quand toute la chaîne est purgée', () => {
    const db = migratedDb();
    const audit = new SqliteAuditLog(db);
    const last = tx(db, (t) => [audit.record(t, event), audit.record(t, event)].at(-1));
    if (!last) throw new Error('entrée attendue');
    tx(db, (t) =>
      audit.append(t, { seq: 2, hash: last.hash, at: NOW, signature: 'sig', keyId: CONTRACT_AUDIT_KEY_ID }),
    );
    db.prepare("INSERT INTO setting (key, value, updated_at) VALUES ('audit.purge_in_progress', '1', 0)").run();
    db.prepare('DELETE FROM audit_event').run();
    db.prepare("DELETE FROM setting WHERE key = 'audit.purge_in_progress'").run();
    expect(audit.head()).toBeNull();
    const next = tx(db, (t) => audit.record(t, event));
    expect(next.seq).toBe(3);
    expect(next.prevHash).toBe(last.hash);
  });

  it('traduit un refus du trigger de chaînage en erreur typée, sans le message SQL', () => {
    const db = migratedDb();
    const audit = new SqliteAuditLog(db);
    // Refus du trigger simulé (il ne survient qu'avec une base altérée) : même message que 0002.
    db.exec(
      "CREATE TEMP TRIGGER refuse BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'audit chain mismatch'); END",
    );
    let error: { code?: string; message: string } | null = null;
    try {
      tx(db, (t) => audit.record(t, event));
    } catch (caught) {
      error = caught as { code?: string; message: string };
    }
    expect(error?.code).toBe('AUDIT_CHAIN_MISMATCH');
    expect(error?.message).not.toContain('audit chain mismatch');
    expect(audit.head()).toBeNull();
  });

  it('refuse un filtre invalide (AUDIT_FILTER_INVALID)', () => {
    const audit = new SqliteAuditLog(migratedDb());
    const page = { afterSeq: 0, limit: 10 };
    expect(codeOf(() => audit.list({ from: Number.NaN }, page))).toBe('AUDIT_FILTER_INVALID');
    expect(codeOf(() => audit.list({ to: 1.5 }, page))).toBe('AUDIT_FILTER_INVALID');
    expect(codeOf(() => audit.list({ actor: 'x'.repeat(300) }, page))).toBe('AUDIT_FILTER_INVALID');
    expect(codeOf(() => audit.list({ action: 'a.b' }, page))).toBe('aucune erreur');
  });

  it('refuse une signature de point de contrôle trop longue (AUDIT_CHECKPOINT_INVALID)', () => {
    const db = migratedDb();
    const audit = new SqliteAuditLog(db);
    const first = tx(db, (t) => audit.record(t, event));
    const signature = 's'.repeat(64 * 1024 + 1);
    expect(
      codeOf(() =>
        tx(db, (t) => audit.append(t, { seq: 1, hash: first.hash, at: NOW, signature, keyId: CONTRACT_AUDIT_KEY_ID })),
      ),
    ).toBe('AUDIT_CHECKPOINT_INVALID');
  });
});
