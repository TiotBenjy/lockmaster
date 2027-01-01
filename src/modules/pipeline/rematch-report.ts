import { z } from 'zod';
import type { Db } from '#db/connection.js';
import { listEscalationRows, listFailureRows } from '#db/repos/rematch.js';
import { listRepositories } from '#db/repos/repositories.js';
import type {
  RematchEscalationView,
  RematchFailureView,
  RematchReport,
  RematchReportQuery,
} from './rematch-report.types.js';

// Rapports du re-matching (docs/04 §5), en lecture seule, lus dans l'état que le job tient à jour
// (rematch_escalation, rematch_failure) : aggravations en cours des paquets encore approuvés, et paquets
// qu'il ne parvient plus à réévaluer. Filtrés par dépôt en SQL (dépôts lisibles, et celui demandé), les plus
// récents d'abord, au plus `limit` lignes : `truncated` dit s'il en reste.

const unacceptedSchema = z
  .array(
    z.object({
      ruleId: z.string().max(64),
      vulnIds: z.array(z.string().max(128)).max(16),
      vulnCount: z.number().int().nonnegative(),
    }),
  )
  .max(16);

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

/** Dépôts du rapport : lisibles par l'appelant (une question par dépôt), et le seul demandé s'il y en a un. */
function reportRepoIds(db: Db, query: RematchReportQuery): string[] {
  return listRepositories(db)
    .filter((repo) => query.repo === undefined || repo.name === query.repo)
    .filter((repo) => query.canSee(repo.name))
    .map((repo) => repo.id);
}

/** Une ligne de plus que demandé, pour savoir si la liste est tronquée. */
function bounded<T>(rows: readonly T[], limit: number): RematchReport<T> {
  return { items: rows.slice(0, limit), truncated: rows.length > limit };
}

export function listRematchEscalations(db: Db, query: RematchReportQuery): RematchReport<RematchEscalationView> {
  const rows = listEscalationRows(db, { repoIds: reportRepoIds(db, query), limit: query.limit + 1 });
  const views = rows.map((row) => {
    const unaccepted = unacceptedSchema.safeParse(parseJson(row.unaccepted));
    return {
      packageId: row.packageId,
      repo: row.repoName,
      name: row.name,
      version: row.version,
      arch: row.arch,
      verdict: row.verdict,
      escalatedAt: row.escalatedAt,
      unaccepted: unaccepted.success ? unaccepted.data : null,
    };
  });
  return bounded(views, query.limit);
}

export function listRematchFailures(db: Db, query: RematchReportQuery): RematchReport<RematchFailureView> {
  const rows = listFailureRows(db, { repoIds: reportRepoIds(db, query), limit: query.limit + 1 });
  const views = rows.map((row) => ({
    packageId: row.packageId,
    repo: row.repoName,
    name: row.name,
    version: row.version,
    arch: row.arch,
    code: row.code,
    failedAt: row.failedAt,
  }));
  return bounded(views, query.limit);
}
