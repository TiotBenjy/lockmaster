import { z } from 'zod';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Database } from '../schema.js';
import type { Tx } from '../tx.js';
import type {
  EscalationState,
  FailureState,
  PolicyRun,
  RematchCandidate,
  RematchListQuery,
  RematchStaleStates,
} from './rematch.types.js';

// Accès du re-matching quotidien (docs/04 §5, docs/05 rematch_escalation, rematch_failure) : paquets
// approuvés, évaluation acceptée à l'approbation et dernière évaluation, état des aggravations et des séries
// d'échecs. Écritures dans la transaction du job, avec l'audit écrit par l'appelant.

const nameList = z.array(z.string());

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

/** Dernier scan_run `policy` du paquet ; `acceptedOnly` : commencé au plus tard à son `updated_at`. */
function policyRun(db: Db, packageId: string, acceptedOnly: boolean): PolicyRun | undefined {
  let query = qb
    .selectFrom('scan_run as s')
    .innerJoin('package_version as p', 'p.id', 's.package_id')
    .select(['s.id', 's.summary'])
    .where('s.package_id', '=', packageId)
    .where('s.scanner', '=', 'policy');
  if (acceptedOnly) query = query.whereRef('s.started_at', '<=', 'p.updated_at');
  return first(db, query.orderBy('s.started_at', 'desc').orderBy('s.id', 'desc').limit(1));
}

/**
 * Évaluation acceptée à l'approbation : dernier scan_run `policy` commencé au plus tard à l'entrée dans l'état
 * courant (`updated_at`). Le re-matching ne change pas `updated_at` d'un paquet qu'il notifie, et n'écrit
 * qu'après `updated_at` (rematch-package.ts).
 */
export function acceptedPolicyRun(db: Db, packageId: string): PolicyRun | undefined {
  return policyRun(db, packageId, true);
}

/** Dernière évaluation de la politique du paquet (admission ou re-matching). */
export function latestPolicyRun(db: Db, packageId: string): PolicyRun | undefined {
  return policyRun(db, packageId, false);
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

/** Enregistre (ou remplace) l'aggravation en cours d'un paquet. */
export function saveEscalation(t: Tx, state: EscalationState): void {
  const row = {
    package_id: state.packageId,
    verdict: state.verdict,
    unaccepted: state.unaccepted,
    escalated_at: state.escalatedAt,
  };
  const { package_id: _, ...update } = row;
  run(
    t,
    qb
      .insertInto('rematch_escalation')
      .values(row)
      .onConflict((oc) => oc.column('package_id').doUpdateSet(update)),
  );
}

/**
 * Verdict de l'aggravation en cours constatée depuis la dernière approbation du paquet, s'il y en a une. Celle que
 * l'approbation a acceptée reste enregistrée jusqu'au passage suivant : elle est plus ancienne que `updated_at`.
 */
export function escalationSinceApproval(db: Db, packageId: string): EscalationState['verdict'] | undefined {
  const query = qb
    .selectFrom('rematch_escalation as e')
    .innerJoin('package_version as p', 'p.id', 'e.package_id')
    .select('e.verdict')
    .where('e.package_id', '=', packageId)
    .whereRef('e.escalated_at', '>', 'p.updated_at');
  return first(db, query)?.verdict;
}

export function clearEscalation(t: Tx, packageId: string): void {
  run(t, qb.deleteFrom('rematch_escalation').where('package_id', '=', packageId));
}

/** Paquets dont une série d'échecs est ouverte. */
export function openFailureIds(db: Db): Set<string> {
  return new Set(all(db, qb.selectFrom('rematch_failure').select('package_id')).map((row) => row.package_id));
}

export function openFailure(t: Tx, state: FailureState): void {
  const row = { package_id: state.packageId, code: state.code, failed_at: state.failedAt };
  run(
    t,
    qb
      .insertInto('rematch_failure')
      .values(row)
      .onConflict((oc) => oc.column('package_id').doNothing()),
  );
}

export function closeFailure(t: Tx, packageId: string): void {
  run(t, qb.deleteFrom('rematch_failure').where('package_id', '=', packageId));
}

function staleEscalations(db: Db): string[] {
  const query = qb
    .selectFrom('rematch_escalation as state')
    .innerJoin('package_version as p', 'p.id', 'state.package_id')
    .select('state.package_id')
    .where('p.state', '!=', 'approved')
    .orderBy('state.package_id');
  return all(db, query).map((row) => row.package_id);
}

function staleFailures(db: Db): string[] {
  const query = qb
    .selectFrom('rematch_failure as state')
    .innerJoin('package_version as p', 'p.id', 'state.package_id')
    .select('state.package_id')
    .where('p.state', '!=', 'approved')
    .orderBy('state.package_id');
  return all(db, query).map((row) => row.package_id);
}

/** États restés sur un paquet qui n'est plus approuvé (retiré, supprimé, réexaminé). */
export function staleRematchStates(db: Db): RematchStaleStates {
  return { escalations: staleEscalations(db), failures: staleFailures(db) };
}

function identityColumns() {
  return [
    'p.id as packageId',
    'r.name as repoName',
    'p.name as name',
    'p.version as version',
    'p.arch as arch',
  ] as const;
}

/** Aggravations des paquets approuvés des dépôts donnés, les plus récentes d'abord, au plus `limit`. */
export function listEscalationRows(db: Db, query: RematchListQuery) {
  if (query.repoIds.length === 0) return [];
  const rows = qb
    .selectFrom('rematch_escalation as e')
    .innerJoin('package_version as p', 'p.id', 'e.package_id')
    .innerJoin('repository as r', 'r.id', 'p.repo_id')
    .select([
      ...identityColumns(),
      'e.verdict as verdict',
      'e.unaccepted as unaccepted',
      'e.escalated_at as escalatedAt',
    ])
    .where('p.state', '=', 'approved')
    .where('p.repo_id', 'in', [...query.repoIds])
    .orderBy('e.escalated_at', 'desc')
    .orderBy('p.id')
    .limit(query.limit);
  return all(db, rows);
}

/** Séries d'échecs ouvertes des paquets approuvés des dépôts donnés, les plus récentes d'abord. */
export function listFailureRows(db: Db, query: RematchListQuery) {
  if (query.repoIds.length === 0) return [];
  const rows = qb
    .selectFrom('rematch_failure as f')
    .innerJoin('package_version as p', 'p.id', 'f.package_id')
    .innerJoin('repository as r', 'r.id', 'p.repo_id')
    .select([...identityColumns(), 'f.code as code', 'f.failed_at as failedAt'])
    .where('p.state', '=', 'approved')
    .where('p.repo_id', 'in', [...query.repoIds])
    .orderBy('f.failed_at', 'desc')
    .orderBy('p.id')
    .limit(query.limit);
  return all(db, rows);
}
