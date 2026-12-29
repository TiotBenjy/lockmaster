import type { ParsedPackage } from '#domain/package.js';
import type { PackageVersionTable } from '../schema.js';

// Types de l'accès aux paquets reçus (docs/05 artifact, package_version, channel_entry). Le code est dans
// packages.ts.

export type PackageState = PackageVersionTable['state'];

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
}

export interface NewPackage {
  id: string;
  repoId: string;
  parsed: ParsedPackage;
  state: PackageState;
  uploadedBy: string | null;
  now: number;
}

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
  now: number;
}

export interface PackageIdentity {
  repoId: string;
  name: string;
  version: string;
  arch: string;
}
