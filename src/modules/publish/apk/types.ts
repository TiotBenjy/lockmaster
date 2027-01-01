import type { PublishablePackage } from '#db/repos/publication.types.js';

// Types de la publication APK. Le code est dans les fichiers voisins.

/** Ce que le publieur APK reçoit du reste de l'application. */
export interface ApkPublisherOptions {
  /** Identifiant `C:` lu dans le paquet à l'analyse ; undefined s'il manque en base. */
  indexChecksum(pkg: PublishablePackage): string | undefined;
}
