import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { PublishedKey } from '../publisher.types.js';

// Types de la publication APK. Le code est dans les fichiers voisins.

/** Ce que le publieur APK reçoit du reste de l'application. */
export interface ApkPublisherOptions {
  /** Identifiant `C:` lu dans le paquet à l'analyse ; undefined s'il manque en base. */
  indexChecksum(pkg: PublishablePackage): string | undefined;
  /**
   * Nom du fichier de clé publique, `<nom>.rsa.pub` : le même dans `.SIGN.RSA256.<nom>.rsa.pub`, sous keys/ et
   * dans les instructions client, sinon apk répond « UNTRUSTED signature ».
   */
  keyFileName(repoName: string, key: PublishedKey): string;
}
