import type { PackageVersionTable } from '../schema.js';
import type { PackageRecord } from './packages.types.js';

// Types des lectures de la politique. Le code est dans policy-inputs.ts.

export interface PolicyInputPackage {
  id: string;
  repoId: string;
  name: string;
  arch: string;
}

/** `uploadedBy` null seulement pour un miroir planifié (sinon déposant inconnu pour la politique). */
export type PackageProvenance = Pick<PackageRecord, 'uploadedBy'> & { origin: PackageVersionTable['origin'] };

export interface NameOwnership {
  /** Motifs `allowed_names` des autres dépôts. */
  patterns: string[];
  /** Noms de paquets présents dans les autres dépôts. */
  names: ReadonlySet<string>;
}
