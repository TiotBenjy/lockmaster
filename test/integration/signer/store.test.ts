import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { migrateSignerDatabase } from '../../../src/signer/migrations.js';
import { openSignerDatabase, type SignerDb } from '../../../src/signer/store.js';
import { holdExclusiveLock, isOpenInProcess, writeNotADatabase } from '../../helpers/sqlite-files.js';

// Réglages de connexion de signer.db (ADR-0002, ADR-0009), vérifiés sur une vraie base fichier
// (le mode WAL n'existe pas en mémoire).

const NOW = 1_800_000_000_000;
let dir: string;
let db: SignerDb;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lockmaster-signer-db-'));
  db = openSignerDatabase(join(dir, 'signer.db'), { create: true });
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('openSignerDatabase', () => {
  it('pose les pragmas exigés par ADR-0002 sur une base fichier', () => {
    expect(db.pragma('journal_mode', { simple: true })).toBe('wal');
    expect(db.pragma('synchronous', { simple: true })).toBe(1);
    expect(db.pragma('foreign_keys', { simple: true })).toBe(1);
    expect(db.pragma('busy_timeout', { simple: true })).toBe(5000);
    expect(db.pragma('trusted_schema', { simple: true })).toBe(0);
    expect(db.pragma('recursive_triggers', { simple: true })).toBe(1);
  });

  it('un pragma en échec : erreur typée SIGNER_DB_UNAVAILABLE et base refermée', () => {
    const path = join(dir, 'not-a-database.db');
    writeNotADatabase(path);
    expect(() => openSignerDatabase(path, { create: false })).toThrow(
      expect.objectContaining({ name: 'LockmasterError', code: 'SIGNER_DB_UNAVAILABLE' }),
    );
    expect(isOpenInProcess(path)).toBe(false);
  });

  it('attend une autre connexion qui tient la base au lieu de renvoyer SQLITE_BUSY', async () => {
    const path = join(dir, 'locked.db');
    const other = new Database(path);
    other.exec('CREATE TABLE t (x INTEGER)');
    other.close();
    const lock = await holdExclusiveLock(path, 300);
    const locked = openSignerDatabase(path, { create: false });
    try {
      expect(locked.pragma('journal_mode', { simple: true })).toBe('wal');
    } finally {
      locked.close();
      await lock.released;
    }
  });

  it('les migrations passent avec trusted_schema = OFF', () => {
    expect(migrateSignerDatabase(db, NOW).length).toBeGreaterThan(0);
  });
});
