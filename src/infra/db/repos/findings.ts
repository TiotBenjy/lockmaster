import { qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { NewFinding } from './findings.types.js';

// Constats d'une analyse CVE (docs/05 finding), écrits dans la transaction qui conclut l'analyse.

/** Un fait inconnu reste NULL : jamais ramené à « non ». */
function kevBit(inKev: boolean | null): 0 | 1 | null {
  if (inKev === null) return null;
  return inKev ? 1 : 0;
}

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
      in_kev: kevBit(finding.inKev),
      fix_state: finding.fixState,
      fix_versions: JSON.stringify(finding.fixVersions),
      first_seen: finding.firstSeen,
    } as const;
    run(t, qb.insertInto('finding').values(row));
  }
}
