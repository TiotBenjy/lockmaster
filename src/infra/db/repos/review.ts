import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { FindingRow, PendingPackageRow } from './review.types.js';
import type { ScannerName } from './scans.types.js';

// Lectures de la file de revue (docs/04 §4) : paquets `pending_review`, constats de leur dernière analyse
// CVE et résumés des dernières analyses. Aucune écriture : les décisions passent par la transition d'état.

export function listPendingPackages(db: Db): PendingPackageRow[] {
  const query = qb
    .selectFrom('package_version as p')
    .innerJoin('repository as r', 'r.id', 'p.repo_id')
    .select([
      'p.id as id',
      'p.repo_id as repoId',
      'r.name as repoName',
      'p.name as name',
      'p.version as version',
      'p.arch as arch',
      'p.uploaded_by as uploadedBy',
      'p.created_at as createdAt',
      'p.updated_at as updatedAt',
    ])
    .where('p.state', '=', 'pending_review')
    .orderBy('p.updated_at')
    .orderBy('p.id');
  return all(db, query);
}

/** Identifiant de la dernière analyse de ce type pour ce paquet. */
function latestScanRun(db: Db, packageId: string, scanner: ScannerName): { id: string; summary: string } | undefined {
  const query = qb
    .selectFrom('scan_run')
    .select(['id', 'summary'])
    .where('package_id', '=', packageId)
    .where('scanner', '=', scanner)
    .orderBy('started_at', 'desc')
    .orderBy('id', 'desc')
    .limit(1);
  return first(db, query);
}

/** Résumé JSON brut de la dernière analyse de ce type ; à valider par l'appelant. */
export function latestScanSummary(db: Db, packageId: string, scanner: ScannerName): string | undefined {
  return latestScanRun(db, packageId, scanner)?.summary;
}

/** NULL : catalogue KEV inconnu à l'analyse, jamais lu comme « non » (0004_finding_kev_unknown). */
function kevFact(inKev: 0 | 1 | null): boolean | null {
  if (inKev === null) return null;
  return inKev === 1;
}

/** Constats de la dernière analyse CVE du paquet. */
export function latestFindings(db: Db, packageId: string): FindingRow[] {
  const scan = latestScanRun(db, packageId, 'grype');
  if (scan === undefined) return [];
  const query = qb
    .selectFrom('finding')
    .select(['vuln_id', 'severity', 'cvss', 'epss', 'epss_percentile', 'in_kev', 'fix_state', 'fix_versions'])
    .where('scan_run_id', '=', scan.id)
    .orderBy('vuln_id');
  return all(db, query).map((row) => ({
    vulnId: row.vuln_id,
    severity: row.severity,
    cvss: row.cvss,
    epss: row.epss,
    epssPercentile: row.epss_percentile,
    inKev: kevFact(row.in_kev),
    fixState: row.fix_state,
    fixVersions: row.fix_versions,
  }));
}
