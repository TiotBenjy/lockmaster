import type { FindingTable } from '../schema.js';

// Types des constats d'analyse CVE (docs/05 finding). Le code est dans findings.ts.

export interface NewFinding {
  scanRunId: string;
  packageId: string;
  vulnId: string;
  severity: FindingTable['severity'];
  cvss: number | null;
  epss: number | null;
  epssPercentile: number | null;
  /** Faux aussi quand le catalogue n'est pas chargé : le fait inconnu n'est porté que par la politique. */
  inKev: boolean;
  fixState: string;
  fixVersions: readonly string[];
  firstSeen: number;
}
