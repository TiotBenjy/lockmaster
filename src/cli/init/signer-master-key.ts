import { lstatSync, type Stats } from 'node:fs';
import { generateMasterKeyText } from '../../crypto/master-key.js';
import { LockmasterError } from '../../domain/errors.js';
import { writeNewFile } from '../../system/files.js';
import type { Identity } from '../privileges.js';
import { checkRootOwnedAncestors } from './ancestors.js';

// Clé maîtresse du signataire, créée par `lockmaster init` lancé en root (paquets, ADR-0018) :
// root:root 0400, lisible par root seul. systemd la transmet au signataire (LoadCredential= de
// lockmaster-signer.service), qui ne la lit jamais dans /etc. L'application la crée mais ne la lit
// jamais : elle déchiffre toutes les clés de signature (ADR-0009). D'une clé existante, init ne contrôle
// que les métadonnées ; le contenu est validé par le signataire à son démarrage (code 78 s'il est
// invalide). Le chemin est fixe : l'application ne lit pas signer.toml (src/signer/ lui est interdit).

export const SIGNER_MASTER_KEY_FILE = '/etc/lockmaster-signer/master.key';
const CREDENTIAL_HINT =
  'clé transmise au signataire par systemd (LoadCredential) ; pour la chiffrer avec systemd-creds : ' +
  '/usr/share/doc/lockmaster/examples/signer-master-key-credential.conf';
/** 32 octets en base64 (44 caractères), suivis ou non d'une fin de ligne. */
const KEY_SIZES = [44, 45];

function lstatOrUndefined(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}

function refused(code: string, path: string, reason: string): LockmasterError {
  // Clé de l'ancien format (lockmaster-signer 0400, root:lockmaster-signer 0440) : la remise en conformité.
  return new LockmasterError(
    code,
    `clé maîtresse du signataire ${path} : ${reason} ; root:root 0400 attendu (ADR-0018) : ` +
      `exécuter « chown root:root ${path} » puis « chmod 0400 ${path} »`,
  );
}

/** Contrôle sans lecture : fichier ordinaire, propriétaire attendu, aucun droit hors propriétaire, taille. */
function checkExistingKey(path: string, stat: Stats, owner: number): void {
  if (!stat.isFile()) throw new LockmasterError('SECRET_FILE_NOT_REGULAR', `${path} n'est pas un fichier ordinaire`);
  const mode = (stat.mode & 0o777).toString(8).padStart(4, '0');
  if (stat.uid !== owner) throw refused('SECRET_FILE_OWNER', path, `propriétaire ${stat.uid}, et non root`);
  if ((stat.mode & 0o037) !== 0) {
    throw refused(
      'SECRET_FILE_PERMISSIONS',
      path,
      `modifiable par le groupe ou accessible à « others » (mode ${mode})`,
    );
  }
  if ((stat.mode & 0o040) !== 0) throw refused('SECRET_FILE_GROUP', path, `lisible par le groupe (mode ${mode})`);
  if (!KEY_SIZES.includes(stat.size)) {
    throw new LockmasterError(
      'MASTER_KEY_INVALID',
      `clé maîtresse du signataire ${path} : ${stat.size} octets, 32 octets en base64 attendus`,
    );
  }
}

/**
 * Crée la clé si elle manque ; sinon contrôle ses métadonnées (fichier ordinaire de root, 0400 ou 0600)
 * et la conserve. `owner` : uid attendu (root ; injectable pour les tests, qui ne tournent pas en root).
 */
export function ensureSignerMasterKey(path: string, superuser: Identity, owner: number = superuser.uid): string {
  checkRootOwnedAncestors(path, superuser, 'KEY_PATH_UNSAFE');
  const existing = lstatOrUndefined(path);
  if (existing?.isSymbolicLink()) {
    throw new LockmasterError('SECRET_FILE_NOT_REGULAR', `fichier secret ${path} : lien symbolique refusé`);
  }
  if (existing) {
    checkExistingKey(path, existing, owner);
    return `clé maîtresse du signataire existante conservée : ${path}`;
  }
  // Clé chiffrée par systemd-creds (drop-in d'exemple) et clé en clair supprimée : rien à recréer.
  if (lstatOrUndefined(`${path}.cred`)) {
    return `clé maîtresse du signataire chiffrée conservée : ${path}.cred (aucune clé en clair créée)`;
  }
  writeNewFile(path, generateMasterKeyText(), 0o400, superuser);
  return `clé maîtresse du signataire créée : ${path}\n${CREDENTIAL_HINT}`;
}
