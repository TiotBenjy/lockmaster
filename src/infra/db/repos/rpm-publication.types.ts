import type { Selectable } from 'kysely';
import type { ArtifactTable, PackageVersionTable, RepositoryTable } from '../schema.js';
import type { SigningKeyRecord } from './signing-keys.js';

/** Ce que la publication RPM lit en plus de `PublishablePackage` (implémentation : rpm-publication.ts). */
export interface RpmPublicationSource {
  /** Chemins installés, en JSON : les positions des données d'index y renvoient. */
  readonly files: Selectable<PackageVersionTable>['files'];
  /** Mode de signature du dépôt du paquet (docs/03 §3.4). */
  readonly signMode: Selectable<RepositoryTable>['sign_mode'];
}

/** De quoi savoir si un paquet a été re-signé, et par quel dépôt. */
export interface RpmResignature {
  readonly artifact: Selectable<ArtifactTable>['sha256'];
  readonly size: Selectable<ArtifactTable>['size'];
  /** Paquet d'origine, si l'artefact est un paquet re-signé, par n'importe quel dépôt. */
  readonly derivedFrom: Selectable<ArtifactTable>['derived_from'];
  /** Clés du dépôt du paquet, sauf celles que ses clients n'acceptent plus. */
  readonly keys: readonly Pick<SigningKeyRecord, 'fingerprint' | 'publicKey'>[];
}
