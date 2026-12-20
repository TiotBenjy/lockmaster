import { existsSync, lstatSync, mkdirSync } from 'node:fs';
import { readSecretFile } from '../config/secret-file.js';
import { generateMasterKeyText, parseMasterKey } from '../crypto/master-key.js';
import { LockmasterError } from '../domain/errors.js';
import type { Clock } from '../domain/ports.js';
import { writeNewFile } from '../system/files.js';
import { signerSystemClock } from './clock.js';
import type { SignerConfig } from './config.js';
import { migrateSignerDatabase } from './migrations.js';
import { markSignerDatabase, openSignerDatabase, signerDatabasePath } from './store.js';

// `lockmaster signer init`, exécuté sous le compte lockmaster-signer (jamais en root) : clé
// maîtresse du signataire (distincte de celle de l'application) vérifiée, ou créée si absente et si
// son dossier le permet ; dossier de données 0700, base marquée et migrée. Idempotent, ne remplace
// jamais une clé ni une base. Sert en dev et en conteneur.
// Paquets (ADR-0018) : la clé root:root 0400 est créée par `sudo lockmaster init`, et `signer serve`
// fait lui-même l'initialisation de la base au démarrage de l'unité (prepareSignerDatabase), avec la clé
// transmise par systemd (LoadCredential=, chemin %d/master.key). Lancé à la main, `signer init` ne peut
// ni lire ni créer cette clé : l'erreur le dit (code 78).

const PACKAGE_HINT_UNREADABLE =
  "paquets : la clé (root:root 0400) n'est lisible que par systemd, qui la transmet au signataire ; " +
  'la base est initialisée au démarrage de lockmaster-signer.service, inutile de lancer `signer init`';
export const PACKAGE_HINT_MISSING = 'paquets : lancer « sudo lockmaster init » ; conteneurs : monter la clé en secret';

function checkOrCreateKey(keyFile: string): string {
  if (existsSync(keyFile)) {
    let content: Buffer;
    try {
      content = readSecretFile(keyFile);
    } catch (error) {
      if (error instanceof LockmasterError && error.code === 'SECRET_FILE_UNREADABLE') {
        throw new LockmasterError(error.code, `${error.message} ; ${PACKAGE_HINT_UNREADABLE}`);
      }
      throw error;
    }
    parseMasterKey(content);
    return `clé maîtresse du signataire existante conservée : ${keyFile}`;
  }
  try {
    writeNewFile(keyFile, generateMasterKeyText(), 0o400);
  } catch (error) {
    if (error instanceof LockmasterError && error.code === 'FILE_CREATE_REFUSED') {
      throw new LockmasterError(
        'NOT_INITIALIZED',
        `clé maîtresse du signataire absente (${keyFile}) et impossible à créer : ${error.message} ; ${PACKAGE_HINT_MISSING}`,
      );
    }
    throw error;
  }
  return `clé maîtresse du signataire créée : ${keyFile}`;
}

export function initSigner(config: SignerConfig, clock: Clock = signerSystemClock): string[] {
  return [checkOrCreateKey(config.security.master_key_file), ...prepareSignerDatabase(config, clock)];
}

/**
 * Dossier de données 0700 (créé s'il manque), base créée si besoin, marquée et migrée. Idempotent.
 * Appelé seulement une fois la clé maîtresse lue et validée : jamais de base sans clé.
 */
export function prepareSignerDatabase(config: SignerConfig, clock: Clock): string[] {
  const lines: string[] = [];
  const dir = config.server.data_dir;
  if (existsSync(dir) || lstatSafe(dir)) {
    const stat = lstatSync(dir);
    if (!stat.isDirectory()) throw new LockmasterError('DATA_DIR_INVALID', `${dir} n'est pas un dossier`);
    if ((stat.mode & 0o077) !== 0) {
      throw new LockmasterError('DATA_DIR_UNSAFE', `${dir} est accessible à d'autres comptes (0700 attendu)`);
    }
  } else {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const path = signerDatabasePath(dir);
  const existed = existsSync(path);
  const db = openSignerDatabase(path, { create: true });
  let applied: string[];
  try {
    markSignerDatabase(db);
    applied = migrateSignerDatabase(db, clock.now().getTime());
  } finally {
    db.close();
  }
  lines.push(existed ? `base du signataire conservée : ${path}` : `base du signataire créée : ${path}`);
  if (applied.length > 0) lines.push(`migrations appliquées : ${applied.join(', ')}`);
  return lines;
}

function lstatSafe(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}
