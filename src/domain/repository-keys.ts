import type { ApkKeyIdentity } from './repository-keys.types.js';
import { invalidKey, KEY_FINGERPRINT } from './signing-key.js';

// Noms des fichiers de clé publique (docs/03 §5), identiques sous keys/ du serveur de dépôt et sur les
// clients : source unique pour la publication et pour les instructions client. Un fichier par dépôt : une clé
// ne vaut que pour son dépôt (SEC-05).

/**
 * Longueur gardée du nom du dépôt dans un nom de clé apk. L'entrée `.SIGN.RSA256.<nom>` de l'APKINDEX doit
 * tenir dans les 99 caractères d'un nom du tar canonique (src/formats/common/tar-canonical.ts) :
 * 13 (`.SIGN.RSA256.`) + 11 (`lockmaster-`) + 48 + 9 (date) + 9 (empreinte) + 8 (`.rsa.pub`) = 98.
 * Un nom de dépôt tronqué reste distingué par l'empreinte.
 */
const APK_REPO_NAME_LENGTH = 48;
const FINGERPRINT_PREFIX_LENGTH = 8;

/** Trousseau apt : forme binaire et armure (`Signed-By` choisit la lecture d'après l'extension). */
export function aptKeyringFiles(repoName: string) {
  const base = `lockmaster-${repoName}-archive-keyring`;
  return { binary: `${base}.gpg`, armored: `${base}.asc` };
}

export function rpmKeyFile(repoName: string): string {
  return `RPM-GPG-KEY-lockmaster-${repoName}`;
}

/**
 * Nom d'une clé apk : apk cherche dans /etc/apk/keys le fichier nommé dans `.SIGN.RSA256.<nom>`, donc deux
 * clés d'un dépôt doivent porter deux noms. La date seule ne suffit pas (rotation le jour de la création) :
 * le début de l'empreinte la complète.
 */
export function apkKeyFile(key: ApkKeyIdentity): string {
  const created = new Date(key.createdAt);
  if (Number.isNaN(created.getTime()) || !KEY_FINGERPRINT.test(key.fingerprint)) throw invalidKey();
  const day = created.toISOString().slice(0, 10).replaceAll('-', '');
  const repoName = key.repoName.slice(0, APK_REPO_NAME_LENGTH);
  return `lockmaster-${repoName}-${day}-${key.fingerprint.slice(0, FINGERPRINT_PREFIX_LENGTH)}.rsa.pub`;
}
