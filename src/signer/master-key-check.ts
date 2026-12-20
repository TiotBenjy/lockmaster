import { timingSafeEqual } from 'node:crypto';
import { seal, unseal } from '../crypto/seal.js';
import { LockmasterError } from '../domain/errors.js';
import { SqliteKeyStore } from './keystore-sqlite.js';
import type { SignerDb } from './store.js';

// Témoin de clé maîtresse (migration 0002, ADR-0018) : une valeur fixe scellée avec la clé maîtresse du
// signataire. Au démarrage, une clé maîtresse qui ne la déchiffre pas (clé remplacée, base d'une autre
// installation) est refusée avant toute écriture, au lieu de servir une base dont aucune clé ne se
// déchiffre. Seul le signataire, qui détient la clé maîtresse, peut poser ce témoin.

const WITNESS = Buffer.from('lockmaster-signer master key check v1', 'utf8');
const CONTEXT = { table: 'master_key_check', column: 'sealed', id: '1' };

const mismatch = () =>
  new LockmasterError(
    'MASTER_KEY_MISMATCH',
    "la clé maîtresse du signataire ne correspond pas à la base signer.db (clé remplacée ou base d'une autre installation)",
  );

function hasTable(db: SignerDb, name: string): boolean {
  return db.prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?").get(name) !== undefined;
}

function storedWitness(db: SignerDb): Buffer | undefined {
  if (!hasTable(db, 'master_key_check')) return undefined;
  const row = db.prepare('SELECT sealed FROM master_key_check WHERE id = 1').get() as { sealed: Buffer } | undefined;
  return row?.sealed;
}

/**
 * Vérifie, sans rien écrire, que `masterKey` est celle de la base : témoin déchiffré, ou, pour une base
 * antérieure au témoin, au moins une clé déchiffrée. Base sans témoin ni clé : rien à vérifier.
 */
export function verifyMasterKey(db: SignerDb, masterKey: Buffer): void {
  const sealed = storedWitness(db);
  if (sealed !== undefined) {
    let plain: Buffer;
    try {
      plain = unseal(masterKey, sealed, CONTEXT);
    } catch {
      throw mismatch();
    }
    if (plain.length !== WITNESS.length || !timingSafeEqual(plain, WITNESS)) throw mismatch();
    return;
  }
  if (!hasTable(db, 'key')) return;
  if (new SqliteKeyStore(db, masterKey).decryptsAnyKey() === false) throw mismatch();
}

/** Pose le témoin s'il manque (base migrée, clé maîtresse déjà vérifiée par verifyMasterKey). */
export function recordMasterKeyCheck(db: SignerDb, masterKey: Buffer, now: number): boolean {
  if (storedWitness(db) !== undefined) return false;
  db.prepare('INSERT INTO master_key_check (id, sealed, created_at) VALUES (1, ?, ?)').run(
    seal(masterKey, WITNESS, CONTEXT),
    now,
  );
  return true;
}
