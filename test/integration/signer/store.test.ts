import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { migrateSignerDatabase } from '../../../src/signer/migrations.js';
import { openSignerDatabase, type SignerDb } from '../../../src/signer/store.js';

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

  it('les migrations passent avec trusted_schema = OFF', () => {
    expect(migrateSignerDatabase(db, NOW).length).toBeGreaterThan(0);
  });
});
