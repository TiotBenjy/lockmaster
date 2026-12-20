import type { Selectable } from 'kysely';
import type { Db } from '../db/connection.js';
import { all, first, qb, run } from '../db/query.js';
import type { AuditCheckpointTable, AuditEventTable } from '../db/schema.js';
import type { Tx } from '../db/tx.js';
import { AUDIT_GENESIS, auditHash, checkpointPayload, validateAuditEvent } from '../domain/audit.js';
import { LockmasterError } from '../domain/errors.js';
import {
  type AuditEventInput,
  type AuditFilter,
  type AuditHead,
  type AuditPage,
  type AuditReader,
  type AuditRecord,
  type AuditRecorder,
  type CheckpointRecord,
  type CheckpointWriter,
  MAX_AUDIT_PAGE,
} from './types.js';

// Audit chaîné en SQLite (docs/05 audit_event et audit_checkpoint, invariant 9, SEC-21). Les triggers de
// 0002_audit_chain imposent déjà le chaînage ; ce module calcule l'entrée suivante et traduit leurs refus
// en erreurs typées, sans le message SQL. Codes propres à ce module, en plus de ceux de types.ts :
// AUDIT_CHAIN_MISMATCH (refus du trigger de chaînage : base altérée), AUDIT_FILTER_INVALID,
// AUDIT_WRITE_FAILED (autre échec d'écriture, cause gardée pour le journal de l'opérateur).

const MAX_SIGNATURE_LENGTH = 64 * 1024;
const MAX_FILTER_TEXT = 256;

type EventRow = Selectable<AuditEventTable>;
type CheckpointRow = Selectable<AuditCheckpointTable>;

const isConstraint = (error: unknown) => String((error as { code?: unknown }).code).startsWith('SQLITE_CONSTRAINT');

function writeFailed(error: unknown, constraint: LockmasterError): LockmasterError {
  if (isConstraint(error)) return constraint;
  return new LockmasterError('AUDIT_WRITE_FAILED', "écriture de l'audit impossible", { cause: error });
}

const toRecord = (row: EventRow): AuditRecord => ({
  seq: row.seq,
  at: row.at,
  actor: row.actor,
  ip: row.ip,
  action: row.action,
  target: row.target,
  details: JSON.parse(row.details) as Record<string, unknown>,
  prevHash: row.prev_hash,
  hash: row.hash,
});

const toCheckpoint = (row: CheckpointRow): CheckpointRecord => ({
  seq: row.seq,
  hash: row.hash,
  at: row.at,
  signature: row.signature,
  keyId: row.key_id,
});

function validatePage(page: AuditPage): void {
  const { afterSeq, limit } = page;
  const valid =
    Number.isSafeInteger(afterSeq) &&
    afterSeq >= 0 &&
    Number.isSafeInteger(limit) &&
    limit >= 1 &&
    limit <= MAX_AUDIT_PAGE;
  if (!valid)
    throw new LockmasterError('AUDIT_PAGE_INVALID', `tranche d'audit invalide (1 à ${MAX_AUDIT_PAGE} entrées)`);
}

function validateFilter(filter: AuditFilter): void {
  const texts = [filter.actor, filter.action, filter.target];
  const bounds = [filter.from, filter.to];
  const valid =
    texts.every((text) => text === undefined || (typeof text === 'string' && text.length <= MAX_FILTER_TEXT)) &&
    bounds.every((bound) => bound === undefined || Number.isSafeInteger(bound));
  if (!valid) throw new LockmasterError('AUDIT_FILTER_INVALID', "filtre d'audit invalide");
}

function validateCheckpoint(checkpoint: CheckpointRecord & { keyId: string }): void {
  try {
    checkpointPayload(checkpoint);
  } catch {
    throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', 'point de contrôle mal formé');
  }
  const { signature, keyId } = checkpoint;
  if (typeof signature !== 'string' || signature.length === 0 || signature.length > MAX_SIGNATURE_LENGTH) {
    throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', 'signature absente ou trop longue');
  }
  if (typeof keyId !== 'string' || keyId.length === 0) {
    throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', "clé d'audit absente");
  }
}

export class SqliteAuditLog implements AuditRecorder, AuditReader, CheckpointWriter {
  readonly #db: Db;

  constructor(db: Db) {
    this.#db = db;
  }

  /** Le marquage `Tx` ne vaut qu'au typage : à l'exécution, la transaction doit être ouverte sur cette base. */
  #requireTx(t: Tx): void {
    if (t !== this.#db || !t.inTransaction) {
      throw new LockmasterError('AUDIT_NO_TX', "audit : aucune transaction ouverte sur la base de l'audit");
    }
  }

  /** Suite de la chaîne : tête, sinon (table purgée en entier) dernier point de contrôle, sinon genèse. */
  #next(t: Tx): { seq: number; prevHash: string } {
    const last = this.head() ?? this.#lastCheckpointHead(t);
    return last === null ? { seq: 1, prevHash: AUDIT_GENESIS } : { seq: last.seq + 1, prevHash: last.hash };
  }

  #lastCheckpointHead(db: Db): AuditHead | null {
    const row = first(db, qb.selectFrom('audit_checkpoint').select(['seq', 'hash']).orderBy('seq', 'desc').limit(1));
    return row === undefined ? null : { seq: row.seq, hash: row.hash };
  }

  record(t: Tx, event: AuditEventInput): AuditRecord {
    this.#requireTx(t);
    const details = validateAuditEvent(event);
    const { seq, prevHash } = this.#next(t);
    const { at, actor, ip, action, target } = event;
    const hash = auditHash({ prevHash, seq, at, actor, ip, action, target, details });
    const row: EventRow = { seq, at, actor, ip, action, target, details, prev_hash: prevHash, hash };
    try {
      run(t, qb.insertInto('audit_event').values(row));
    } catch (error) {
      throw writeFailed(error, new LockmasterError('AUDIT_CHAIN_MISMATCH', "chaîne d'audit incohérente en base"));
    }
    return toRecord(row);
  }

  head(): AuditHead | null {
    const row = first(this.#db, qb.selectFrom('audit_event').select(['seq', 'hash']).orderBy('seq', 'desc').limit(1));
    return row === undefined ? null : { seq: row.seq, hash: row.hash };
  }

  list(filter: AuditFilter, page: AuditPage): AuditRecord[] {
    validatePage(page);
    validateFilter(filter);
    let query = qb.selectFrom('audit_event').selectAll().where('seq', '>', page.afterSeq);
    if (filter.actor !== undefined) query = query.where('actor', '=', filter.actor);
    if (filter.action !== undefined) query = query.where('action', '=', filter.action);
    if (filter.target !== undefined) query = query.where('target', '=', filter.target);
    if (filter.from !== undefined) query = query.where('at', '>=', filter.from);
    if (filter.to !== undefined) query = query.where('at', '<=', filter.to);
    return all(this.#db, query.orderBy('seq').limit(page.limit)).map(toRecord);
  }

  lastCheckpoint(): CheckpointRecord | null {
    const row = first(this.#db, qb.selectFrom('audit_checkpoint').selectAll().orderBy('seq', 'desc').limit(1));
    return row === undefined ? null : toCheckpoint(row);
  }

  append(t: Tx, checkpoint: CheckpointRecord & { keyId: string }): void {
    this.#requireTx(t);
    validateCheckpoint(checkpoint);
    const { seq, hash, at, signature, keyId } = checkpoint;
    try {
      run(t, qb.insertInto('audit_checkpoint').values({ seq, hash, at, signature, key_id: keyId }));
    } catch (error) {
      throw writeFailed(
        error,
        new LockmasterError('AUDIT_CHECKPOINT_MISMATCH', 'point de contrôle étranger à la chaîne ou déjà enregistré'),
      );
    }
  }
}
