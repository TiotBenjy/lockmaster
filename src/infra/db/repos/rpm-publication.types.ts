import type { Selectable } from 'kysely';
import type { ArtifactTable, PackageVersionTable, RepositoryTable } from '../schema.js';
import type { SigningKeyRecord } from './signing-keys.js';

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

/** De quoi savoir si un paquet a été re-signé, et par quel dépôt. */
export interface RpmResignature {
  readonly artifact: Selectable<ArtifactTable>['sha256'];
  readonly size: Selectable<ArtifactTable>['size'];
  /** Paquet d'origine, si l'artefact est un paquet re-signé, par n'importe quel dépôt. */
  readonly derivedFrom: Selectable<ArtifactTable>['derived_from'];
  /** Clés du dépôt du paquet, sauf celles que ses clients n'acceptent plus. */
  readonly keys: readonly Pick<SigningKeyRecord, 'fingerprint' | 'publicKey'>[];
}
