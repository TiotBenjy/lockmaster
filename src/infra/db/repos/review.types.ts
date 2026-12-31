import type { FindingTable } from '../schema.js';

// Types des lectures de la file de revue (docs/04 §4). Le code est dans review.ts.

/** Paquet en attente de revue, avec son dépôt. */
export interface PendingPackageRow {
  id: string;
  repoId: string;
  repoName: string;
  name: string;
  version: string;
  arch: string;
  uploadedBy: string | null;
  createdAt: number;
  /** Dernier changement d'état : entrée dans la file. */
  updatedAt: number;
}

export interface FindingRow {
  vulnId: string;
  severity: FindingTable['severity'];
  cvss: number | null;
  epss: number | null;
  epssPercentile: number | null;
  /** null : appartenance au catalogue KEV inconnue lors de l'analyse. */
  inKev: boolean | null;
  fixState: string | null;
  fixVersions: string | null;
}
