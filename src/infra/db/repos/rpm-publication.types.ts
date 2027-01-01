import type { Selectable } from 'kysely';
import type { ArtifactTable, PackageVersionTable, RepositoryTable } from '../schema.js';

/** Ce que la publication RPM relit d'un paquet au moment de l'écrire (implémentation : rpm-publication.ts). */
export interface RpmPublicationSource {
  /** Fichier que ces colonnes décrivent : il a pu être remplacé depuis la lecture de la liste des paquets. */
  readonly artifact: Selectable<PackageVersionTable>['artifact'];
  readonly metadata: Selectable<PackageVersionTable>['metadata'];
  /** Chemins installés, en JSON : les positions des données d'index y renvoient. */
  readonly files: Selectable<PackageVersionTable>['files'];
  /** Mode de signature du dépôt du paquet (docs/03 §3.4). */
  readonly signMode: Selectable<RepositoryTable>['sign_mode'];
}

/** Fichier actuel d'un paquet re-signé pour son dépôt. */
export interface ResignedRpmFile {
  readonly artifact: Selectable<ArtifactTable>['sha256'];
  readonly size: Selectable<ArtifactTable>['size'];
}
