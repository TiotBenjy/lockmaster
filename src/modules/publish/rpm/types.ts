import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { RpmPublicationSource } from '#db/repos/rpm-publication.types.js';
import type { RpmIndex } from '#domain/package-index.types.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import type { Repomd } from '#formats/rpm/repomd.types.js';

// Types du publieur RPM. Le code est dans les fichiers voisins.

/** Octets de l'en-tête principal dans un .rpm, tels que `rpm:header-range` les annonce. */
export type RpmHeaderRange = RpmIndex['headerRange'];

export interface RpmPublisherOptions {
  /** Colonnes lues en base pour un paquet ; undefined si sa ligne n'existe plus. */
  readonly packageSource: (packageId: string) => RpmPublicationSource | undefined;
  /**
   * Position de l'en-tête principal dans le fichier du paquet, si ce fichier a été re-signé pour son dépôt avec une
   * clé que les clients de ce dépôt acceptent ; undefined sinon.
   */
  readonly resignedHeader: (packageId: string) => Promise<RpmHeaderRange | undefined>;
  /** Taille décompressée de primary.xml et filelists.xml au-delà de laquelle un index est signalé. */
  readonly slowIndexBytes?: number;
}

/** Paquet relu et vérifié, prêt à être décrit dans n'importe quelle architecture du dépôt. */
export interface DescribedRpm {
  readonly pkg: PublishablePackage;
  /** Sans `href` : il dépend de l'architecture du dépôt où le paquet est listé. */
  readonly entry: Omit<RpmRepodataEntry, 'href'>;
  readonly source: RpmPublicationSource;
}

/** Fichiers de repodata/ d'une architecture, sans repomd.xml. */
export interface RepodataFiles {
  /** Nom de fichier -> contenu compressé. */
  readonly files: ReadonlyMap<string, Uint8Array>;
  /** Ce que repomd.xml en dit. */
  readonly data: Repomd['data'];
}
