import { qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { NewFinding } from './findings.types.js';

// Constats d'une analyse CVE (docs/05 finding), écrits dans la transaction qui conclut l'analyse.

export function insertFindings(t: Tx, findings: readonly NewFinding[]): void {
  for (const finding of findings) {
    const row = {
      scan_run_id: finding.scanRunId,
      package_id: finding.packageId,
      vuln_id: finding.vulnId,
      severity: finding.severity,
      cvss: finding.cvss,
      epss: finding.epss,
      epss_percentile: finding.epssPercentile,
      in_kev: finding.inKev ? 1 : 0,
      fix_state: finding.fixState,
      fix_versions: JSON.stringify(finding.fixVersions),
      first_seen: finding.firstSeen,
    } as const;
    run(t, qb.insertInto('finding').values(row));
  }
}
