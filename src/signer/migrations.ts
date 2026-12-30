import type Database from 'better-sqlite3';
import { applyMigrations, type Migration } from '#system/sqlite-migrations.js';
import signer from './migrations/0001_signer.sql';
import masterKeyCheck from './migrations/0002_master_key_check.sql';

// Migrations de la base du signataire (signer.db, ADR-0009), embarquées dans son bundle. Même moteur
// que l'application (src/infra/system/sqlite-migrations.ts), aucune table en commun.

export const SIGNER_MIGRATIONS: readonly Migration[] = [
  { version: 1, name: 'signer', sql: signer },
  { version: 2, name: 'master_key_check', sql: masterKeyCheck },
];

/** Applique les migrations en attente ; rend leurs noms. */
export function migrateSignerDatabase(db: Database.Database, now: number): string[] {
  return applyMigrations(db, SIGNER_MIGRATIONS, now);
}
