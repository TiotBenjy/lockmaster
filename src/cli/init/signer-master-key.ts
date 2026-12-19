import { lstatSync, type Stats } from 'node:fs';
import { readSecretFile } from '../../config/secret-file.js';
import { generateMasterKeyText, parseMasterKey } from '../../crypto/master-key.js';
import { LockmasterError } from '../../domain/errors.js';
import { writeNewFile } from '../../system/files.js';
import type { Identity } from '../privileges.js';
import { checkRootOwnedAncestors } from './ancestors.js';

// Clé maîtresse du signataire, créée par `lockmaster init` lancé en root (paquets, ADR-0018) :
// root:root 0400, lisible par root seul. systemd la transmet au signataire (LoadCredential= de
// lockmaster-signer.service), qui ne la lit jamais dans /etc. Le chemin est fixe : l'application
// ne lit pas signer.toml (src/signer/ lui est interdit) ; `--signer-master-key` sert aux tests.

export const SIGNER_MASTER_KEY_FILE = '/etc/lockmaster-signer/master.key';
const CREDENTIAL_HINT =
  'clé transmise au signataire par systemd (LoadCredential) ; pour la chiffrer avec systemd-creds : ' +
  '/usr/share/doc/lockmaster/examples/signer-master-key-credential.conf';

function lstatOrUndefined(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}

/** Crée la clé si elle manque ; sinon la vérifie (fichier ordinaire de root, 0400 ou 0600) et la conserve. */
export function ensureSignerMasterKey(path: string, superuser: Identity): string {
  checkRootOwnedAncestors(path, superuser, 'KEY_PATH_UNSAFE');
  const existing = lstatOrUndefined(path);
  if (existing?.isSymbolicLink()) {
    throw new LockmasterError('SECRET_FILE_NOT_REGULAR', `fichier secret ${path} : lien symbolique refusé`);
  }
  if (existing) {
    // Aucun groupe admis : une clé lisible par un groupe est refusée, même root.
    parseMasterKey(readSecretFile(path, { allowedUids: [superuser.uid], allowedGids: [] }));
    return `clé maîtresse du signataire existante conservée : ${path}`;
  }
  // Clé chiffrée par systemd-creds (drop-in d'exemple) et clé en clair supprimée : rien à recréer.
  if (lstatOrUndefined(`${path}.cred`)) {
    return `clé maîtresse du signataire chiffrée conservée : ${path}.cred (aucune clé en clair créée)`;
  }
  writeNewFile(path, generateMasterKeyText(), 0o400, superuser);
  return `clé maîtresse du signataire créée : ${path}\n${CREDENTIAL_HINT}`;
}
