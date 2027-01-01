import type { ParsedPackage } from '#domain/package.js';

// Types du générateur d'APKINDEX (implémentation : index-builder.ts).

/** Paquet à écrire dans un index : identité, taille du fichier et identifiant `C:` viennent de Lockmaster. */
export interface ApkIndexEntry extends Pick<ParsedPackage, 'name' | 'version' | 'arch' | 'size' | 'control'> {
  readonly indexChecksum: string;
}

/** Bloc prêt à écrire, avec ce qu'il faut pour le trier. */
export interface ApkIndexBlock extends Pick<ApkIndexEntry, 'name' | 'version' | 'arch'> {
  /** Lignes `X:valeur`, chacune terminée par un saut de ligne. */
  readonly text: string;
  /** Clés de .PKGINFO dont le texte n'a pas pu être écrit : informatives, sans effet sur la résolution. */
  readonly omitted: readonly string[];
  /** Nombre de `D:` x nombre de `p:` : ce que le paquet coûte à chaque commande apk d'un client du canal. */
  readonly resolutionCost: number;
}

/** Contenu d'un APKINDEX.tar.gz publié. */
export interface SignedApkIndex {
  /** Nom du fichier de clé publique cherché par apk dans /etc/apk/keys (`<nom>.rsa.pub`). */
  readonly keyFile: string;
  readonly signature: Uint8Array;
  /** Flux gzip signé (DESCRIPTION puis APKINDEX). */
  readonly index: Uint8Array;
}
