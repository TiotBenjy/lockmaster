import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { holdExclusiveLock, isOpenInProcess, writeNotADatabase } from '../../helpers/sqlite-files.js';

// Réglages de connexion de la base de l'application (ADR-0002) : ils portent des invariants
// (audit en ajout seul, schéma non fiable), d'où une vérification sur une vraie base fichier
// (le mode WAL n'existe pas en mémoire).

const NOW = 1_800_000_000_000;
let dir: string;
let db: Db;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lockmaster-db-'));
  db = openDatabase(join(dir, 'lockmaster.db'), { create: true });
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

const insertAudit = (verb: string, actor: string) =>
  db
    .prepare(
      `${verb} INTO audit_event (seq, at, actor, action, details, prev_hash, hash) VALUES (1, 0, ?, 'x', '{}', ?, ?)`,
    )
    // Première entrée chaînée depuis la genèse, exigée depuis 0002_audit_chain.
    .run(actor, '0'.repeat(64), 'b'.repeat(64));

describe('openDatabase', () => {
  it('pose les pragmas exigés par ADR-0002 sur une base fichier', () => {
    expect(db.pragma('journal_mode', { simple: true })).toBe('wal');
    expect(db.pragma('synchronous', { simple: true })).toBe(1);
    expect(db.pragma('foreign_keys', { simple: true })).toBe(1);
    expect(db.pragma('busy_timeout', { simple: true })).toBe(5000);
    expect(db.pragma('trusted_schema', { simple: true })).toBe(0);
    expect(db.pragma('recursive_triggers', { simple: true })).toBe(1);
  });

  it('les migrations passent avec trusted_schema = OFF', () => {
    expect(migrateDatabase(db, NOW).length).toBeGreaterThan(0);
  });

  it('un pragma en échec : erreur typée DB_UNAVAILABLE et base refermée', () => {
    const path = join(dir, 'not-a-database.db');
    writeNotADatabase(path);
    expect(() => openDatabase(path, { create: false })).toThrow(
      expect.objectContaining({ name: 'LockmasterError', code: 'DB_UNAVAILABLE' }),
    );
    expect(isOpenInProcess(path)).toBe(false);
  });

  it('attend une autre connexion qui tient la base au lieu de renvoyer SQLITE_BUSY', async () => {
    const path = join(dir, 'locked.db');
    const other = new Database(path);
    other.exec('CREATE TABLE t (x INTEGER)');
    other.close();
    const lock = await holdExclusiveLock(path, 300);
    const locked = openDatabase(path, { create: false });
    try {
      expect(locked.pragma('journal_mode', { simple: true })).toBe('wal');
    } finally {
      locked.close();
      await lock.released;
    }
  });

  it("INSERT OR REPLACE ne remplace pas une entrée d'audit existante", () => {
    migrateDatabase(db, NOW);
    insertAudit('INSERT', 'system');
    // Refusé par le chaînage (0002) avant même la suppression implicite que bloque recursive_triggers.
    expect(() => insertAudit('INSERT OR REPLACE', 'mallory')).toThrow(/append-only|audit chain mismatch/);
    expect(() => insertAudit('REPLACE', 'mallory')).toThrow(/append-only|audit chain mismatch/);
    expect(db.prepare('SELECT seq, actor FROM audit_event').all()).toEqual([{ seq: 1, actor: 'system' }]);
  });
});
