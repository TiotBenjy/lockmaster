import { existsSync, lstatSync, mkdirSync, type Stats } from 'node:fs';
import { readSecretFile } from '../config/secret-file.js';
import { generateMasterKeyText, parseMasterKey } from '../crypto/master-key.js';
import { LockmasterError } from '../domain/errors.js';
import type { Clock } from '../domain/ports.js';
import { writeNewFile } from '../system/files.js';
import { signerSystemClock } from './clock.js';
import type { SignerConfig } from './config.js';
import { recordMasterKeyCheck, verifyMasterKey } from './master-key-check.js';
import { migrateSignerDatabase } from './migrations.js';
import { markSignerDatabase, openSignerDatabase, openSignerDatabaseReadOnly, signerDatabasePath } from './store.js';

// `lockmaster signer init` (dev, conteneurs), sous le compte lockmaster-signer : clé maîtresse du
// signataire vérifiée, ou créée si absente et si son dossier le permet, puis base (prepareSignerDatabase).
// Idempotent, ne remplace jamais une clé ni une base. Paquets (ADR-0018) : la clé root:root 0400 vient de
// `sudo lockmaster init` et `signer serve` prépare la base à son démarrage (clé reçue par LoadCredential=) ;
// lancé à la main, `signer init` ne peut ni lire ni créer cette clé : l'erreur le dit (code 78).

const PACKAGE_HINT_UNREADABLE =
  "paquets : la clé (root:root 0400) n'est lisible que par systemd, qui la transmet au signataire ; " +
  'la base est initialisée au démarrage de lockmaster-signer.service, inutile de lancer `signer init`';
export const PACKAGE_HINT_MISSING = 'paquets : lancer « sudo lockmaster init » ; conteneurs : monter la clé en secret';

function checkOrCreateKey(keyFile: string, databasePath: string): { line: string; masterKey: Buffer } {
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
    return { line: `clé maîtresse du signataire existante conservée : ${keyFile}`, masterKey: parseMasterKey(content) };
  }
  // Une base existe : la clé qui chiffre ses clés de signature a disparu. En générer une autre rendrait
  // la base inutilisable ; il faut restaurer la clé d'origine (sauvegarde).
  if (existsSync(databasePath)) {
    throw new LockmasterError(
      'NOT_INITIALIZED',
      `clé maîtresse du signataire absente (${keyFile}) alors que la base du signataire existe déjà ` +
        `(${databasePath}) : aucune clé créée ; restaurer la clé d'origine depuis la sauvegarde`,
    );
  }
  const text = generateMasterKeyText();
  try {
    writeNewFile(keyFile, text, 0o400);
  } catch (error) {
    if (error instanceof LockmasterError && error.code === 'FILE_CREATE_REFUSED') {
      throw new LockmasterError(
        'NOT_INITIALIZED',
        `clé maîtresse du signataire absente (${keyFile}) et impossible à créer : ${error.message} ; ${PACKAGE_HINT_MISSING}`,
      );
    }
    throw error;
  }
  return { line: `clé maîtresse du signataire créée : ${keyFile}`, masterKey: parseMasterKey(Buffer.from(text)) };
}

export function initSigner(config: SignerConfig, clock: Clock = signerSystemClock): string[] {
  const { line, masterKey } = checkOrCreateKey(
    config.security.master_key_file,
    signerDatabasePath(config.server.data_dir),
  );
  return [line, ...prepareSignerDatabase(config, clock, masterKey)];
}

/**
 * Dossier de données 0700 (créé s'il manque), base créée si besoin, marquée et migrée, témoin de clé
 * maîtresse posé. Idempotent. Appelé seulement une fois la clé maîtresse lue et validée : jamais de base
 * sans clé. Une base d'une autre application ou d'une autre clé maîtresse est refusée avant toute écriture.
 */
export function prepareSignerDatabase(config: SignerConfig, clock: Clock, masterKey: Buffer): string[] {
  const dir = config.server.data_dir;
  const stat = lstatOrUndefined(dir);
  if (stat !== undefined) {
    if (!stat.isDirectory()) throw new LockmasterError('DATA_DIR_INVALID', `${dir} n'est pas un dossier`);
    if ((stat.mode & 0o077) !== 0) {
      throw new LockmasterError('DATA_DIR_UNSAFE', `${dir} est accessible à d'autres comptes (0700 attendu)`);
    }
  } else {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const path = signerDatabasePath(dir);
  const existed = existsSync(path);
  // Contrôles en lecture seule d'abord (base étrangère, témoin) : sur un refus, le fichier de base reste
  // inchangé, pas même passé en WAL s'il était en journal classique (openSignerDatabaseReadOnly).
  if (existed) {
    const readOnly = openSignerDatabaseReadOnly(path);
    try {
      verifyMasterKey(readOnly, masterKey);
    } finally {
      readOnly.close();
    }
  }
  const db = openSignerDatabase(path, { create: true });
  let applied: string[];
  try {
    markSignerDatabase(db);
    applied = migrateSignerDatabase(db, clock.now().getTime());
    recordMasterKeyCheck(db, masterKey, clock.now().getTime());
  } finally {
    db.close();
  }
  const line = existed ? `base du signataire conservée : ${path}` : `base du signataire créée : ${path}`;
  return applied.length > 0 ? [line, `migrations appliquées : ${applied.join(', ')}`] : [line];
}

function lstatOrUndefined(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}
