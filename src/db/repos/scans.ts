import type { Db } from '../connection.js';
import { all, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { NewScanRun, ScannerName } from './scans.types.js';

// Exécutions d'analyse d'un paquet (docs/05 scan_run) : une ligne par étape (format, clamav, grype,
// policy), écrite dans la transaction de la transition qui la conclut (docs/04 §1).

export function insertScanRun(t: Tx, scan: NewScanRun): void {
  const row = {
    id: scan.id,
    package_id: scan.packageId,
    scanner: scan.scanner,
    scanner_version: scan.scannerVersion,
    db_version: scan.dbVersion,
    status: scan.status,
    summary: JSON.stringify(scan.summary),
    started_at: scan.startedAt,
    finished_at: scan.finishedAt,
  };
  run(t, qb.insertInto('scan_run').values(row));
}

/** Analyseurs passés (`pass`) pour ce paquet depuis `since` (début de la validation en cours). */
export function passedScannersSince(db: Db, packageId: string, since: number): Set<ScannerName> {
  const query = qb
    .selectFrom('scan_run')
    .select('scanner')
    .where('package_id', '=', packageId)
    .where('status', '=', 'pass')
    .where('started_at', '>=', since);
  return new Set(all(db, query).map((row) => row.scanner));
}
