import type { Selectable } from 'kysely';
import type { ParsedPackage } from '#domain/package.js';
import type { PackageVersionTable } from '../schema.js';
import type { PackageMetadata } from './package-metadata.types.js';

// Types de l'accès aux paquets reçus (docs/05 artifact, package_version, channel_entry). Le code est dans
// packages.ts.

export type PackageState = PackageVersionTable['state'];
export type RejectionCause = NonNullable<Selectable<PackageVersionTable>['rejection']>;

export interface PackageRecord {
  id: string;
  repoId: string;
  artifact: string;
  name: string;
  version: string;
  arch: string;
  state: PackageState;
  uploadedBy: string | null;
  createdAt: number;
  updatedAt: number;
  /** Cause du rejet (état rejected, conservée à la suppression). */
  rejection: RejectionCause | null;
  /** Début de la dernière validation. */
  validationStartedAt: number | null;
}

export interface NewPackage {
  id: string;
  repoId: string;
  parsed: ParsedPackage;
  /** Un paquet n'entre qu'en received : la suite passe par le pipeline (trigger package_insert_state, 0007). */
  state: 'received';
  uploadedBy: string | null;
  now: number;
}

/** Ce qu'un paquet déclare de lui-même, relu en base sans rouvrir son contenu. */
export type PackageDescription = Pick<ParsedPackage, 'name' | 'version' | 'arch'> & PackageMetadata;

/** Version d'un même nom et d'une même architecture : sert à détecter deux chemins `pool/` identiques. */
export interface PackageVariant {
  id: string;
  version: string;
  artifact: string;
  sourceName: string | null;
}

/** Changement d'état conditionnel : appliqué seulement si l'état vaut encore `from`. */
export interface PackageStateChange {
  id: string;
  from: PackageState;
  to: PackageState;
  rejection: RejectionCause | null;
  validationStartedAt: number | null;
  now: number;
}

export interface PackageIdentity {
  repoId: string;
  name: string;
  version: string;
  arch: string;
}
