import type { PackageVersionTable } from '../schema.js';

// Types des lectures de la politique. Le code est dans policy-inputs.ts.

export interface PolicyInputPackage {
  id: string;
  repoId: string;
  name: string;
  arch: string;
}

export interface PackageProvenance {
  origin: PackageVersionTable['origin'];
  /** Compte déposant ; null seulement pour un miroir planifié (sinon déposant inconnu pour la politique). */
  uploadedBy: string | null;
}

/** PROVISOIRE : VulnEnrichment de repos/feeds.types.ts (branche des flux). */
export interface VulnEnrichment {
  inKev: boolean | null;
  epss: number | null;
  epssPercentile: number | null;
}

export interface NameOwnership {
  /** Motifs `allowed_names` des autres dépôts. */
  patterns: string[];
  /** Noms de paquets présents dans les autres dépôts. */
  names: ReadonlySet<string>;
}
