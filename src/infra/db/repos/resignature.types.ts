import type { ParsedPackage } from '#domain/package.js';

// Types de la re-signature des RPM approuvés (docs/05 package_resignature). Le code est dans resignature.ts.

export interface ResignatureRecord {
  packageId: string;
  /** Contenu reçu : toujours la source d'une re-signature, même la seconde. */
  original: string;
  /** Blob écrit par un essai qui ne l'a pas encore retenu. */
  candidate: string | null;
  resigned: string | null;
  keyFingerprint: string | null;
  /** Compte à l'origine de l'approbation, null pour la politique. */
  requestedBy: string | null;
  requestedAt: number;
  /** Null : re-signature en attente, le paquet est hors de tout canal. */
  completedAt: number | null;
  /** Code du dernier échec, tant que la re-signature n'est pas achevée. */
  lastError: string | null;
}

export interface ResignatureRequest {
  packageId: string;
  requestedBy: string | null;
  now: number;
}

/** Artefact re-signé à retenir : relu en entier, il remplace le contenu du paquet et ses données d'index. */
export interface CompletedResignature {
  packageId: string;
  original: string;
  parsed: ParsedPackage;
  keyFingerprint: string;
  now: number;
}
