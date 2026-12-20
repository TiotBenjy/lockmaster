import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { recordMasterKeyCheck, verifyMasterKey } from '../../../src/signer/master-key-check.js';
import { migrateSignerDatabase } from '../../../src/signer/migrations.js';
import { markSignerDatabase, openSignerDatabase, type SignerDb } from '../../../src/signer/store.js';

// Témoin de clé maîtresse (ADR-0018) : la pose vérifie un témoin déjà présent au lieu de l'ignorer.
// Cas de course : un autre processus pose le témoin avec une autre clé entre le contrôle en lecture
// seule (verifyMasterKey) et l'écriture (recordMasterKeyCheck).

let dir: string;
let db: SignerDb;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lockmaster-witness-'));
  db = openSignerDatabase(join(dir, 'signer.db'), { create: true });
  markSignerDatabase(db);
  migrateSignerDatabase(db, 0);
});
afterEach(() => {
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

describe('recordMasterKeyCheck', () => {
  it('pose le témoin une fois ; relancé avec la même clé, le vérifie sans rien écrire', () => {
    const key = randomBytes(32);
    expect(recordMasterKeyCheck(db, key, 0)).toBe(true);
    expect(recordMasterKeyCheck(db, key, 1)).toBe(false);
    expect(db.prepare('SELECT created_at FROM master_key_check').all()).toEqual([{ created_at: 0 }]);
  });

  it("témoin posé par une autre clé entre le contrôle et l'écriture : MASTER_KEY_MISMATCH (78)", () => {
    const mine = randomBytes(32);
    verifyMasterKey(db, mine);
    const other = openSignerDatabase(join(dir, 'signer.db'), { create: false });
    try {
      recordMasterKeyCheck(other, randomBytes(32), 0);
    } finally {
      other.close();
    }
    expect(() => recordMasterKeyCheck(db, mine, 1)).toThrow(expect.objectContaining({ code: 'MASTER_KEY_MISMATCH' }));
  });
});
