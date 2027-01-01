import type { Db } from '#db/connection.js';
import { listEscalatedRows } from '#db/repos/rematch.js';
import { latestScanSummary } from '#db/repos/review.js';
import { isBlockingEscalation } from '#domain/rematch.js';
import { reviewRules } from './policy-summary.js';
import type { RematchEscalationView } from './rematch-report.types.js';

// Rapport « nouveaux CVE bloquants dans le catalogue publié » (docs/04 §5) : paquets encore approuvés dont le
// dernier verdict de politique, rendu par le re-matching, est plus sévère que celui accepté à l'approbation
// et les retiendrait (revue ou blocage). Une aggravation ensuite adoucie (CVE disparue, waiver) en sort.
// Lecture seule ; la portée est filtrée par dépôt (`canSee`).

export function listRematchEscalations(db: Db, canSee: (repoName: string) => boolean): RematchEscalationView[] {
  const views: RematchEscalationView[] = [];
  for (const row of listEscalatedRows(db)) {
    if (!canSee(row.repoName)) continue;
    if (!isBlockingEscalation(row.approvedVerdict, row.verdict)) continue;
    views.push({
      packageId: row.packageId,
      repo: row.repoName,
      name: row.name,
      version: row.version,
      arch: row.arch,
      approvedVerdict: row.approvedVerdict,
      verdict: row.verdict,
      ruleId: row.ruleId,
      escalatedAt: row.decidedAt,
      rules: reviewRules(latestScanSummary(db, row.packageId, 'policy')),
    });
  }
  return views;
}
