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
  /** null : catalogue KEV jamais chargé ou périmé, fait inconnu enregistré tel quel. */
  inKev: boolean | null;
  fixState: string;
  fixVersions: readonly string[];
  firstSeen: number;
}
