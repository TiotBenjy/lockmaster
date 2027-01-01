import type { Selectable } from 'kysely';
import type { ArtifactTable, PackageVersionTable, RepositoryTable } from '../schema.js';

/** Ce que la publication RPM lit en plus de `PublishablePackage` (implémentation : rpm-publication.ts). */
export interface RpmPublicationSource {
  /** Chemins installés, en JSON : les positions des données d'index y renvoient. */
  readonly files: Selectable<PackageVersionTable>['files'];
  /** Paquet d'origine, si l'artefact est un paquet re-signé. */
  readonly derivedFrom: Selectable<ArtifactTable>['derived_from'];
  /** Mode de signature du dépôt du paquet (docs/03 §3.4). */
  readonly signMode: Selectable<RepositoryTable>['sign_mode'];
}
