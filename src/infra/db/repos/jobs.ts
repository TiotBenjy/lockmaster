import type { Selectable } from 'kysely';
import { z } from 'zod';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { JobTable } from '../schema.js';
import type { Tx } from '../tx.js';
import type { JobRecord, NewJob } from './jobs.types.js';

// File de jobs persistante (docs/05 job, docs/01 §4, R3) : un job survit au redémarrage (running ->
// queued à la reprise). `dedupe_key` coalesce les demandes identiques EN FILE : elle est mise de côté quand le
// job démarre, si bien qu'un changement survenu pendant son exécution remet un job en file.

const payloadSchema = z.record(z.string(), z.unknown());
/** Erreur enregistrée pour un job que l'arrêt brutal du processus a interrompu. */
export const INTERRUPTED = 'JOB_INTERRUPTED';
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

/**
 * Clé d'un job en cours : propre à ce job, elle ne regroupe plus les demandes, mais garde la clé d'origine pour la
 * lui rendre si le processus s'arrête brutalement.
 */
function runningKeyPrefix(id: string): string {
  return `running:${id}:`;
}

function runningKey(id: string, dedupeKey: string | null): string | null {
  if (dedupeKey === null) return null;
  return `${runningKeyPrefix(id)}${dedupeKey}`;
}

function originalKey({ id, dedupe_key: key }: Selectable<JobTable>): string | null {
  const prefix = runningKeyPrefix(id);
  if (key === null || !key.startsWith(prefix)) return key;
  return key.slice(prefix.length);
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
    dedupeKey: originalKey(row),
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

/** Vrai si un job de cette clé attend une échéance à venir ; faux s'il est déjà dû, ou en cours (clé mise de côté). */
export function isJobDelayed(db: Db, dedupeKey: string, now: number): boolean {
  const query = qb
    .selectFrom('job')
    .select('id')
    .where('dedupe_key', '=', dedupeKey)
    .where('state', '=', 'queued')
    .where('run_after', '>', now);
  return first(db, query) !== undefined;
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

/** Ramène à `latest` au plus tard le job en file de cette clé, même s'il attend le rejeu d'un échec. */
export function capJobDelay(t: Tx, dedupeKey: string, latest: number): void {
  const query = qb
    .updateTable('job')
    .set({ run_after: latest })
    .where('dedupe_key', '=', dedupeKey)
    .where('state', '=', 'queued')
    .where('run_after', '>', latest);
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

/** Plus ancien job dû de ces types qu'un arrêt brutal a interrompu à son dernier essai. */
function nextInterruptedJob(t: Tx, kinds: readonly string[], now: number): Selectable<JobTable> | undefined {
  if (kinds.length === 0) return undefined;
  return first(t, oldestDueJob(kinds, now).where('error', '=', INTERRUPTED));
}

/**
 * Prend un job dû parmi `kinds` et le passe en `running` (dedupe_key mise de côté) : d'abord l'un des premiers essais
 * d'un type de `priorityKinds`, puis un job interrompu de `promptResumeKinds`, sinon le plus ancien.
 */
export function claimJob(
  t: Tx,
  kinds: readonly string[],
  now: number,
  priorityKinds: readonly string[] = [],
  promptResumeKinds: readonly string[] = [],
): JobRecord | undefined {
  if (kinds.length === 0) return undefined;
  const claimable = (candidates: readonly string[]) => candidates.filter((kind) => kinds.includes(kind));
  const row =
    nextPriorityJob(t, claimable(priorityKinds), now) ??
    nextInterruptedJob(t, claimable(promptResumeKinds), now) ??
    first(t, oldestDueJob(kinds, now));
  if (row === undefined) return undefined;

  const attempts = row.attempts + 1;
  const start = qb
    .updateTable('job')
    .set({ state: 'running', started_at: now, attempts, dedupe_key: runningKey(row.id, row.dedupe_key) })
    .where('id', '=', row.id);
  run(t, start);
  // Le job pris garde sa clé d'origine : en cas d'échec, failJob sait si une nouvelle demande attend
  // déjà sous cette clé, ou la lui rend pour le rejeu.
  return { ...toRecord(row), state: 'running', attempts };
}

export function completeJob(t: Tx, id: string, now: number): void {
  const done = { state: 'succeeded', finished_at: now, error: null, dedupe_key: null } as const;
  run(t, qb.updateTable('job').set(done).where('id', '=', id));
}

/** Demande identique qui attend en file, arrivée pendant l'exécution du job. */
function waitingJob(t: Tx, dedupeKey: string | null): Selectable<JobTable> | undefined {
  if (dedupeKey === null) return undefined;
  const query = qb.selectFrom('job').selectAll().where('dedupe_key', '=', dedupeKey).where('state', '=', 'queued');
  return first(t, query);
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
  if (retryAt === null || waitingJob(t, job.dedupeKey) !== undefined) {
    const abandoned = { state: 'failed', finished_at: now, error, dedupe_key: null } as const;
    run(t, qb.updateTable('job').set(abandoned).where('id', '=', job.id));
    return;
  }
  const requeue = qb
    .updateTable('job')
    .set({ state: 'queued', run_after: retryAt, error, dedupe_key: job.dedupeKey })
    .where('id', '=', job.id);
  run(t, requeue);
}

/** Jobs `running` de ces types, au démarrage : un arrêt brutal les a interrompus. */
export function interruptedJobs(t: Tx, kinds: readonly string[]): JobRecord[] {
  if (kinds.length === 0) return [];
  const query = qb.selectFrom('job').selectAll().where('state', '=', 'running').where('kind', 'in', kinds);
  return all(t, query).map(toRecord);
}

/**
 * Reprend à `retryAt` un job interrompu (null : abandon). Une demande identique arrivée pendant son exécution prend
 * sa place, avec ses tentatives et son délai : repartie de zéro, elle arrêterait de nouveau le processus aussitôt.
 */
export function resumeInterruptedJob(t: Tx, job: JobRecord, now: number, retryAt: number | null): void {
  const waiting = waitingJob(t, job.dedupeKey);
  failJob(t, job, INTERRUPTED, now, retryAt);
  if (waiting === undefined || retryAt === null) return;
  const attempts = Math.max(waiting.attempts, job.attempts);
  const inherit = qb
    .updateTable('job')
    .set({ attempts, run_after: Math.max(waiting.run_after, retryAt), error: INTERRUPTED })
    .where('id', '=', waiting.id);
  run(t, inherit);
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
