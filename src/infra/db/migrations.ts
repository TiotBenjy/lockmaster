import { applyMigrations, type Migration } from '#system/sqlite-migrations.js';
import type { Db } from './connection.js';
import init from './migrations/0001_init.sql';
import auditChain from './migrations/0002_audit_chain.sql';
import packageState from './migrations/0003_package_state.sql';
import findingKevUnknown from './migrations/0004_finding_kev_unknown.sql';
import repositoryApkSignMode from './migrations/0005_repository_apk_sign_mode.sql';
import generationFilesSha256 from './migrations/0006_generation_files_sha256.sql';
import packageInsertReceived from './migrations/0007_package_insert_received.sql';
import rematch from './migrations/0008_rematch.sql';
import packageResignature from './migrations/0009_package_resignature.sql';
import packageIndexCost from './migrations/0010_package_index_cost.sql';
import accessRequest from './migrations/0011_access_request.sql';

// Migrations de la base de l'application, embarquées dans le bundle (ADR-0002). Une migration
// fusionnée n'est jamais modifiée : son empreinte est vérifiée à chaque ouverture.

export const APP_MIGRATIONS: readonly Migration[] = [
  { version: 1, name: 'init', sql: init },
  { version: 2, name: 'audit_chain', sql: auditChain },
  { version: 3, name: 'package_state', sql: packageState },
  { version: 4, name: 'finding_kev_unknown', sql: findingKevUnknown },
  { version: 5, name: 'repository_apk_sign_mode', sql: repositoryApkSignMode },
  { version: 6, name: 'generation_files_sha256', sql: generationFilesSha256 },
  { version: 7, name: 'package_insert_received', sql: packageInsertReceived },
  { version: 8, name: 'rematch', sql: rematch },
  { version: 9, name: 'package_resignature', sql: packageResignature },
  { version: 10, name: 'package_index_cost', sql: packageIndexCost },
  { version: 11, name: 'access_request', sql: accessRequest },
];

/** Applique les migrations en attente ; rend leurs noms. */
export function migrateDatabase(db: Db, now: number): string[] {
  return applyMigrations(db, APP_MIGRATIONS, now);
}
