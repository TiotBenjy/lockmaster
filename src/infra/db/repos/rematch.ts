import type { ExpressionBuilder } from 'kysely';
import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { Database } from '../schema.js';
import type { EscalatedRow, PolicyVerdicts, RematchCandidate } from './rematch.types.js';

// Lectures du re-matching quotidien (docs/04 §5) : paquets approuvés et leurs verdicts de politique. Aucune
// écriture : constats, analyses et décisions passent par leurs propres accès, dans la transaction du job.

type PackageScope = ExpressionBuilder<Database, 'package_version'>;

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
      'p.name as name',
      'p.version as version',
      'p.arch as arch',
      'p.source_name as sourceName',
      'p.source_version as sourceVersion',
    ])
    .where('p.state', '=', 'approved')
    .orderBy('p.id');
  return all(db, query);
}

/** Décisions de politique d'un paquet, de la plus récente à la plus ancienne (ULID à égalité de date). */
function policyDecisions(packageId: string) {
  return qb
    .selectFrom('decision as d')
    .innerJoin('package_version as p', 'p.id', 'd.package_id')
    .select('d.verdict')
    .where('d.package_id', '=', packageId)
    .where('d.source', '=', 'policy')
    .orderBy('d.created_at', 'desc')
    .orderBy('d.id', 'desc')
    .limit(1);
}

export function policyVerdicts(db: Db, packageId: string): PolicyVerdicts {
  const latest = first(db, policyDecisions(packageId));
  // Le re-matching ne change pas l'état d'un paquet qu'il notifie : `updated_at` reste l'entrée en `approved`.
  const approved = first(db, policyDecisions(packageId).whereRef('d.created_at', '<=', 'p.updated_at'));
  return { latest: latest?.verdict ?? null, approved: approved?.verdict ?? null };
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

function latestPolicyDecisionId(eb: PackageScope) {
  return eb
    .selectFrom('decision as latest')
    .select('latest.id')
    .whereRef('latest.package_id', '=', 'package_version.id')
    .where('latest.source', '=', 'policy')
    .orderBy('latest.created_at', 'desc')
    .orderBy('latest.id', 'desc')
    .limit(1);
}

function approvedVerdict(eb: PackageScope) {
  return eb
    .selectFrom('decision as accepted')
    .select('accepted.verdict')
    .whereRef('accepted.package_id', '=', 'package_version.id')
    .where('accepted.source', '=', 'policy')
    .whereRef('accepted.created_at', '<=', 'package_version.updated_at')
    .orderBy('accepted.created_at', 'desc')
    .orderBy('accepted.id', 'desc')
    .limit(1)
    .as('approvedVerdict');
}

/** Paquets approuvés dont le dernier verdict de politique est `review` ou `block`, avec celui de l'approbation. */
export function listEscalatedRows(db: Db): EscalatedRow[] {
  const query = qb
    .selectFrom('package_version')
    .innerJoin('repository as r', 'r.id', 'package_version.repo_id')
    .innerJoin('decision as d', 'd.package_id', 'package_version.id')
    .select((eb) => [
      'package_version.id as packageId',
      'r.name as repoName',
      'package_version.name as name',
      'package_version.version as version',
      'package_version.arch as arch',
      'd.verdict as verdict',
      'd.rule_id as ruleId',
      'd.created_at as decidedAt',
      approvedVerdict(eb),
    ])
    .where('package_version.state', '=', 'approved')
    .where('d.id', '=', latestPolicyDecisionId)
    .where('d.verdict', 'in', ['review', 'block'])
    .orderBy('d.created_at', 'desc')
    .orderBy('package_version.id');
  return all(db, query);
}
