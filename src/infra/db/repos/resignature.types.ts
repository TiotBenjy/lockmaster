import type { ParsedPackage } from '#domain/package.js';
import type { RpmIndex } from '#domain/package-index.types.js';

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
  /** Null, ou antérieur à `requestedAt` : re-signature en attente. */
  completedAt: number | null;
  /** Code du dernier échec, tant que la re-signature n'est pas achevée. */
  lastError: string | null;
  /** Échecs de suite de même nature que le dernier. */
  failures: number;
}

export interface ResignatureRequest {
  packageId: string;
  requestedBy: string | null;
  now: number;
}

/**
 * Artefact re-signé à retenir. Taille et empreintes sont celles de son écriture ; des données d'index, seules celles
 * qui dépendent de l'en-tête de signature changent, le reste garde ce qui a été approuvé.
 */
export interface CompletedResignature {
  packageId: string;
  original: string;
  artifact: Pick<ParsedPackage, 'size' | 'digests'>;
  index: Pick<RpmIndex, 'headerRange' | 'archiveSize'>;
  keyFingerprint: string;
  now: number;
}
