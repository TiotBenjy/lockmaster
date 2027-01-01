import type { Selectable } from 'kysely';
import { z } from 'zod';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { JobTable } from '../schema.js';
import type { Tx } from '../tx.js';
import type { JobRecord, NewJob } from './jobs.types.js';

// File de jobs persistante (docs/05 job, docs/01 §4, R3) : un job survit au redémarrage (running ->
// queued à la reprise). `dedupe_key` coalesce les demandes identiques EN FILE : elle est effacée quand le
// job démarre, si bien qu'un changement survenu pendant son exécution remet un job en file.

const payloadSchema = z.record(z.string(), z.unknown());
const MAX_ERROR_LENGTH = 128;

/** Charge utile illisible : vide (le gestionnaire du job la refusera). */
function readPayload(text: string): Record<string, unknown> {
  try {
    const parsed = payloadSchema.safeParse(JSON.parse(text));
    if (parsed.success) return parsed.data;
    return {};
  } catch {
    return {};
  }
}

function toRecord(row: Selectable<JobTable>): JobRecord {
  return {
    id: row.id,
    kind: row.kind,
    payload: readPayload(row.payload),
    state: row.state,
    attempts: row.attempts,
    runAfter: row.run_after,
    error: row.error,
    dedupeKey: row.dedupe_key,
  };
}

/** Met un job en file ; rend faux si un job de même `dedupeKey` attend déjà (coalescé). */
export function enqueueJob(t: Tx, job: NewJob): boolean {
  const query = qb
    .insertInto('job')
    .values({
      id: job.id,
      kind: job.kind,
      payload: JSON.stringify(job.payload),
      state: 'queued',
      attempts: 0,
      run_after: job.runAfter,
      started_at: null,
      finished_at: null,
      error: null,
      created_by: job.createdBy,
      dedupe_key: job.dedupeKey,
    })
    .onConflict((conflict) => conflict.column('dedupe_key').doNothing());
  return run(t, query).changes === 1;
}

/**
 * Avance à `runAfter` le job de cette clé, s'il est prévu plus tard et n'a jamais été tenté. Le rejeu d'un échec
 * garde son délai croissant.
 */
export function bringJobForward(t: Tx, dedupeKey: string, runAfter: number): void {
  const query = qb
    .updateTable('job')
    .set({ run_after: runAfter })
    .where('dedupe_key', '=', dedupeKey)
    .where('state', '=', 'queued')
    .where('attempts', '=', 0)
    .where('run_after', '>', runAfter);
  run(t, query);
}

/** Requête du plus ancien job dû parmi `kinds`. */
function oldestDueJob(kinds: readonly string[], now: number) {
  return qb
    .selectFrom('job')
    .selectAll()
    .where('state', '=', 'queued')
    .where('kind', 'in', kinds)
    .where('run_after', '<=', now)
    .orderBy('run_after')
    .orderBy('id')
    .limit(1);
}

/**
 * Essais pendant lesquels un job d'un type prioritaire garde sa priorité. Cinq couvrent une panne passagère
 * (7 min 30 de délais de rejeu cumulés) ou un arrêt du service pendant un essai. Au-delà, l'ordre normal : des
 * jobs lents, rejoués sans fin sur une cible en panne, occuperaient sinon l'exécuteur en permanence.
 */
const PRIORITY_ATTEMPTS = 5;

/** Plus ancien job dû qui a encore sa priorité. */
function nextPriorityJob(t: Tx, kinds: readonly string[], now: number): Selectable<JobTable> | undefined {
  if (kinds.length === 0) return undefined;
  return first(t, oldestDueJob(kinds, now).where('attempts', '<', PRIORITY_ATTEMPTS));
}

/**
 * Prend un job dû parmi `kinds` et le passe en `running` (dedupe_key effacée) : d'abord l'un des premiers essais
 * d'un type de `priorityKinds`, sinon le plus ancien.
 */
export function claimJob(
  t: Tx,
  kinds: readonly string[],
  now: number,
  priorityKinds: readonly string[] = [],
): JobRecord | undefined {
  if (kinds.length === 0) return undefined;
  const claimablePriorityKinds = priorityKinds.filter((kind) => kinds.includes(kind));
  const row = nextPriorityJob(t, claimablePriorityKinds, now) ?? first(t, oldestDueJob(kinds, now));
  if (row === undefined) return undefined;

  const attempts = row.attempts + 1;
  const start = qb
    .updateTable('job')
    .set({ state: 'running', started_at: now, attempts, dedupe_key: null })
    .where('id', '=', row.id);
  run(t, start);
  // Le job pris garde sa clé d'origine : en cas d'échec, failJob sait si une nouvelle demande attend
  // déjà sous cette clé, ou la lui rend pour le rejeu.
  return { ...toRecord(row), state: 'running', attempts };
}

export function completeJob(t: Tx, id: string, now: number): void {
  run(t, qb.updateTable('job').set({ state: 'succeeded', finished_at: now, error: null }).where('id', '=', id));
}

function anotherJobWaiting(t: Tx, dedupeKey: string | null): boolean {
  if (dedupeKey === null) return false;
  const query = qb.selectFrom('job').select('id').where('dedupe_key', '=', dedupeKey).where('state', '=', 'queued');
  return first(t, query) !== undefined;
}

/**
 * Échec : rejoué à `retryAt` (null : abandon, état `failed`). Si un job de même clé attend déjà, celui-ci
 * s'arrête (`failed`) : l'autre fera le travail. `errorCode` est un code stable, jamais un message.
 */
export function failJob(
  t: Tx,
  job: { id: string; dedupeKey: string | null },
  errorCode: string,
  now: number,
  retryAt: number | null,
): void {
  const error = errorCode.slice(0, MAX_ERROR_LENGTH);
  if (retryAt === null || anotherJobWaiting(t, job.dedupeKey)) {
    run(t, qb.updateTable('job').set({ state: 'failed', finished_at: now, error }).where('id', '=', job.id));
    return;
  }
  const requeue = qb
    .updateTable('job')
    .set({ state: 'queued', run_after: retryAt, error, dedupe_key: job.dedupeKey })
    .where('id', '=', job.id);
  run(t, requeue);
}

/** Reprise au démarrage : les jobs interrompus repassent en file (dedupe_key déjà effacée). */
/** Remet en file les jobs `running` de ces types : un exécuteur ne reprend pas ceux d'un autre. */
export function requeueRunningJobs(t: Tx, kinds: readonly string[], now: number): number {
  if (kinds.length === 0) return 0;
  const query = qb
    .updateTable('job')
    .set({ state: 'queued', run_after: now })
    .where('state', '=', 'running')
    .where('kind', 'in', kinds);
  return run(t, query).changes;
}

/** Jobs en file ou en cours d'un type : ceux dont la demande n'a pas encore abouti ni échoué pour de bon. */
export function unfinishedJobs(db: Db, kind: string): JobRecord[] {
  const query = qb.selectFrom('job').selectAll().where('kind', '=', kind).where('state', 'in', ['queued', 'running']);
  return all(db, query).map(toRecord);
}

/**
 * Charges utiles des jobs de ce type mis en file (ou reportés) entre `from` et `to` inclus, quel que soit leur
 * état. La borne haute écarte les jobs datés du futur par une horloge revenue en arrière.
 */
export function jobPayloadsBetween(db: Db, kind: string, from: number, to: number): Record<string, unknown>[] {
  const query = qb
    .selectFrom('job')
    .select('payload')
    .where('kind', '=', kind)
    .where('run_after', '>=', from)
    .where('run_after', '<=', to);
  return all(db, query).map((row) => readPayload(row.payload));
}

export function listJobs(db: Db, kind: string, limit = 50): JobRecord[] {
  const query = qb.selectFrom('job').selectAll().where('kind', '=', kind).orderBy('id', 'desc').limit(limit);
  return all(db, query).map(toRecord);
}
