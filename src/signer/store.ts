import { join } from 'node:path';
import Database from 'better-sqlite3';
import { LockmasterError } from '../domain/errors.js';

// Base propre du signataire (signer.db, ADR-0009), distincte de celle de l'application : marqueur
// application_id, clés scellées (keystore-sqlite.ts) et journal de signatures chaîné (journal.ts).

export type SignerDb = Database.Database;

/** « LKS1 » : identifie une base du signataire. */
const SIGNER_APPLICATION_ID = 0x4c4b5331;

export const signerDatabasePath = (dataDir: string) => join(dataDir, 'signer.db');

const BUSY_TIMEOUT_MS = 5000;

const foreign = () => new LockmasterError('SIGNER_DB_FOREIGN', "la base existante n'est pas une base du signataire");

/** Ni base du signataire, ni base vide : une base d'une autre application (lecture seule). */
function isForeign(db: SignerDb): boolean {
  const id = db.pragma('application_id', { simple: true });
  if (id === SIGNER_APPLICATION_ID) return false;
  const tables = db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type = 'table'").get() as { n: number };
  return id !== 0 || tables.n > 0;
}

/**
 * Ouvre signer.db avec ses réglages. Une base d'une autre application est refusée (SIGNER_DB_FOREIGN)
 * avant tout pragma qui écrit : elle reste intacte, ni marquée ni passée en WAL.
 */
export function openSignerDatabase(path: string, options: { create: boolean }): SignerDb {
  let db: SignerDb | undefined;
  try {
    db = new Database(path, { fileMustExist: !options.create, timeout: BUSY_TIMEOUT_MS });
    // Délai d'attente posé avant toute lecture et avant le passage en WAL, qui prend un verrou exclusif.
    db.pragma(`busy_timeout = ${BUSY_TIMEOUT_MS}`);
    if (isForeign(db)) {
      db.close();
      db = undefined;
      throw foreign();
    }
    db.pragma('journal_mode = WAL');
    db.pragma('foreign_keys = ON');
    db.pragma('synchronous = NORMAL');
    // Le schéma ne peut appeler que des fonctions SQL sans effet de bord.
    db.pragma('trusted_schema = OFF');
    // Sans lui, INSERT OR REPLACE supprime une ligne sans déclencher les triggers BEFORE DELETE.
    db.pragma('recursive_triggers = ON');
    return db;
  } catch (error) {
    db?.close();
    if (error instanceof LockmasterError) throw error;
    throw new LockmasterError('SIGNER_DB_UNAVAILABLE', `base ${path} inutilisable : ${(error as Error).message}`);
  }
}

/**
 * Base existante en lecture seule, sans aucun réglage qui écrit (contrôles avant toute écriture, comme le
 * témoin de clé maîtresse) : le fichier de base reste inchangé ; pour une base WAL, SQLite peut créer un
 * -wal vide et un -shm à côté. Base d'une autre application : SIGNER_DB_FOREIGN.
 */
export function openSignerDatabaseReadOnly(path: string): SignerDb {
  let db: SignerDb | undefined;
  try {
    db = new Database(path, { readonly: true, fileMustExist: true, timeout: BUSY_TIMEOUT_MS });
    if (isForeign(db)) throw foreign();
    return db;
  } catch (error) {
    db?.close();
    if (error instanceof LockmasterError) throw error;
    throw new LockmasterError('SIGNER_DB_UNAVAILABLE', `base ${path} inutilisable : ${(error as Error).message}`);
  }
}

export function isSignerDatabase(db: SignerDb): boolean {
  return db.pragma('application_id', { simple: true }) === SIGNER_APPLICATION_ID;
}

/** Marque une base vide ; refuse une base existante d'une autre application. */
export function markSignerDatabase(db: SignerDb): void {
  if (isSignerDatabase(db)) return;
  if (isForeign(db)) throw foreign();
  db.pragma(`application_id = ${SIGNER_APPLICATION_ID}`);
}
