import type { ExpressionBuilder } from 'kysely';
import { z } from 'zod';
import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { Database } from '../schema.js';
import type { RematchCandidate, RematchFailureMark, RematchPackageLabel, RematchSummaryRow } from './rematch.types.js';

// Lectures du re-matching quotidien (docs/04 §5) : paquets approuvés, évaluation acceptée à l'approbation,
// dernière évaluation, séries d'échecs. Aucune écriture : constats, analyses, décisions et audit passent par
// leurs propres accès, dans la transaction du job.

type PackageScope = ExpressionBuilder<Database, 'package_version'>;

/** Audits qui ouvrent et ferment une série d'échecs du re-matching d'un paquet. */
export const REMATCH_FAILED_ACTION = 'pkg.rematch_failed';
export const REMATCH_RECOVERED_ACTION = 'pkg.rematch_recovered';

const nameList = z.array(z.string());
const failureDetails = z.object({ code: z.string().max(64) });

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

/** Motifs `allowed_names` du dépôt ; illisibles, aucun nom n'est admis (name-not-owned se déclenche). */
function allowedNamesOf(raw: string): string[] {
  const names = nameList.safeParse(parseJson(raw));
  if (!names.success) return [];
  return names.data;
}

export function listRematchCandidates(db: Db): RematchCandidate[] {
  const query = qb
    .selectFrom('package_version as p')
    .innerJoin('repository as r', 'r.id', 'p.repo_id')
    .select([
      'p.id as id',
      'p.repo_id as repoId',
      'r.name as repoName',
      'r.format as format',
      'r.distro as distro',
      'r.allowed_names as allowedNames',
      'p.name as name',
      'p.version as version',
      'p.arch as arch',
      'p.source_name as sourceName',
      'p.source_version as sourceVersion',
      'p.updated_at as updatedAt',
    ])
    .where('p.state', '=', 'approved')
    .orderBy('p.id');
  return all(db, query).map((row) => ({ ...row, allowedNames: allowedNamesOf(row.allowedNames) }));
}

/** Dernier verdict de politique enregistré pour ce paquet (null : aucun), ULID à égalité de date. */
export function latestPolicyVerdict(db: Db, packageId: string): Database['decision']['verdict'] | null {
  const query = qb
    .selectFrom('decision')
    .select('verdict')
    .where('package_id', '=', packageId)
    .where('source', '=', 'policy')
    .orderBy('created_at', 'desc')
    .orderBy('id', 'desc')
    .limit(1);
  return first(db, query)?.verdict ?? null;
}

/**
 * Résumé JSON brut de l'évaluation acceptée à l'approbation : dernier scan_run `policy` commencé au plus tard à
 * l'entrée dans l'état courant (`updated_at`). Le re-matching ne change pas `updated_at` d'un paquet qu'il
 * notifie, et n'écrit jamais avec une heure antérieure à `updated_at` (rematch-package.ts).
 */
export function acceptedPolicySummary(db: Db, packageId: string): string | undefined {
  const query = qb
    .selectFrom('scan_run as s')
    .innerJoin('package_version as p', 'p.id', 's.package_id')
    .select('s.summary')
    .where('s.package_id', '=', packageId)
    .where('s.scanner', '=', 'policy')
    .whereRef('s.started_at', '<=', 'p.updated_at')
    .orderBy('s.started_at', 'desc')
    .orderBy('s.id', 'desc')
    .limit(1);
  return first(db, query)?.summary;
}

/** Première apparition de chaque vulnérabilité pour ce paquet, toutes analyses confondues. */
export function firstSeenByVulnerability(db: Db, packageId: string): Map<string, number> {
  const query = qb
    .selectFrom('finding')
    .select((eb) => ['vuln_id', eb.fn.min<number>('first_seen').as('firstSeen')])
    .where('package_id', '=', packageId)
    .groupBy('vuln_id');
  return new Map(all(db, query).map((row) => [row.vuln_id, row.firstSeen]));
}

function latestPolicyRunId(eb: PackageScope) {
  return eb
    .selectFrom('scan_run as latest')
    .select('latest.id')
    .whereRef('latest.package_id', '=', 'package_version.id')
    .where('latest.scanner', '=', 'policy')
    .orderBy('latest.started_at', 'desc')
    .orderBy('latest.id', 'desc')
    .limit(1);
}

/** Paquets approuvés et le résumé de leur dernière évaluation (admission ou re-matching). */
export function listLatestPolicySummaries(db: Db): RematchSummaryRow[] {
  const query = qb
    .selectFrom('package_version')
    .innerJoin('repository as r', 'r.id', 'package_version.repo_id')
    .innerJoin('scan_run as s', 's.package_id', 'package_version.id')
    .select([
      'package_version.id as packageId',
      'r.name as repoName',
      'package_version.name as name',
      'package_version.version as version',
      'package_version.arch as arch',
      's.summary as summary',
      's.started_at as evaluatedAt',
    ])
    .where('package_version.state', '=', 'approved')
    .where('s.id', '=', latestPolicyRunId)
    .orderBy('s.started_at', 'desc')
    .orderBy('package_version.id');
  return all(db, query);
}

/**
 * Paquets dont la série d'échecs du re-matching est ouverte : leur dernier audit `pkg.rematch_failed` n'est pas
 * suivi d'un `pkg.rematch_recovered`. Une seule lecture du journal par passage ou par rapport.
 */
export function openRematchFailures(db: Db): Map<string, RematchFailureMark> {
  const lastMarks = qb
    .selectFrom('audit_event')
    .select((eb) => eb.fn.max<number>('seq').as('seq'))
    .where('action', 'in', [REMATCH_FAILED_ACTION, REMATCH_RECOVERED_ACTION])
    .where('target', 'is not', null)
    .groupBy('target');
  const query = qb
    .selectFrom('audit_event')
    .select(['target', 'action', 'details', 'at'])
    .where('seq', 'in', lastMarks)
    .where('action', '=', REMATCH_FAILED_ACTION);
  const marks = new Map<string, RematchFailureMark>();
  for (const row of all(db, query)) {
    if (row.target === null) continue;
    const details = failureDetails.safeParse(parseJson(row.details));
    const code = details.success ? details.data.code : 'REMATCH_FAILED';
    marks.set(row.target, { code, failedAt: row.at });
  }
  return marks;
}

/** Identité lisible des paquets encore approuvés parmi `packageIds`. */
export function approvedPackageIdentities(db: Db, packageIds: readonly string[]): RematchPackageLabel[] {
  if (packageIds.length === 0) return [];
  const query = qb
    .selectFrom('package_version as p')
    .innerJoin('repository as r', 'r.id', 'p.repo_id')
    .select(['p.id as packageId', 'r.name as repoName', 'p.name as name', 'p.version as version', 'p.arch as arch'])
    .where('p.state', '=', 'approved')
    .where('p.id', 'in', [...packageIds])
    .orderBy('p.id');
  return all(db, query);
}
