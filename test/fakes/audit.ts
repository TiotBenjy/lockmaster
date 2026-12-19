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
} from '../../src/audit/types.js';
import type { Tx } from '../../src/db/tx.js';
import { AUDIT_GENESIS, auditHash, checkpointPayload, validateAuditEvent } from '../../src/domain/audit.js';
import { LockmasterError } from '../../src/domain/errors.js';

const copyRecord = (record: AuditRecord): AuditRecord => ({ ...record, details: structuredClone(record.details) });
const MAX_SIGNATURE_LENGTH = 64 * 1024;

/**
 * Audit en mémoire, mêmes règles que l'implémentation SQLite (suite audit-recorder.contract.ts). Ses
 * transactions annulent entrées et points de contrôle ajoutés si le rappel lève ; un `Tx` n'est valable
 * que pendant sa transaction.
 */
export class MemoryAudit implements AuditRecorder, AuditReader, CheckpointWriter {
  readonly #events: AuditRecord[] = [];
  readonly #checkpoints: CheckpointRecord[] = [];
  readonly #open = new Set<Tx>();
  readonly #auditKeys: ReadonlySet<string>;

  /** `auditKeyIds` : clés connues comme clés d'audit (signing_key, purpose = 'audit'). */
  constructor(auditKeyIds: readonly string[] = []) {
    this.#auditKeys = new Set(auditKeyIds);
  }

  transaction<T>(fn: (t: Tx) => T): T {
    const token = Object.freeze({}) as unknown as Tx;
    const saved = { events: this.#events.length, checkpoints: this.#checkpoints.length };
    this.#open.add(token);
    try {
      const result = fn(token);
      if (result instanceof Promise)
        throw new LockmasterError('DB_TX_ASYNC', 'transaction : fonction asynchrone refusée');
      return result;
    } catch (error) {
      this.#events.length = saved.events;
      this.#checkpoints.length = saved.checkpoints;
      throw error;
    } finally {
      this.#open.delete(token);
    }
  }

  #requireOpen(t: Tx): void {
    if (!this.#open.has(t)) throw new LockmasterError('AUDIT_NO_TX', 'audit : aucune transaction ouverte');
  }

  record(t: Tx, event: AuditEventInput): AuditRecord {
    this.#requireOpen(t);
    const details = validateAuditEvent(event);
    const last = this.#events.at(-1);
    const row = {
      seq: (last?.seq ?? 0) + 1,
      at: event.at,
      actor: event.actor,
      ip: event.ip,
      action: event.action,
      target: event.target,
      prevHash: last?.hash ?? AUDIT_GENESIS,
    };
    const record: AuditRecord = {
      ...row,
      details: JSON.parse(details) as Record<string, unknown>,
      hash: auditHash({ ...row, details }),
    };
    this.#events.push(record);
    return copyRecord(record);
  }

  head(): AuditHead | null {
    const last = this.#events.at(-1);
    return last === undefined ? null : { seq: last.seq, hash: last.hash };
  }

  list(filter: AuditFilter, page: AuditPage): AuditRecord[] {
    const { afterSeq, limit } = page;
    if (
      !Number.isSafeInteger(afterSeq) ||
      afterSeq < 0 ||
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > MAX_AUDIT_PAGE
    ) {
      throw new LockmasterError('AUDIT_PAGE_INVALID', `tranche d'audit invalide (1 à ${MAX_AUDIT_PAGE} entrées)`);
    }
    return this.#events
      .filter(
        (record) =>
          record.seq > afterSeq &&
          (filter.actor === undefined || record.actor === filter.actor) &&
          (filter.action === undefined || record.action === filter.action) &&
          (filter.target === undefined || record.target === filter.target) &&
          (filter.from === undefined || record.at >= filter.from) &&
          (filter.to === undefined || record.at <= filter.to),
      )
      .slice(0, limit)
      .map(copyRecord);
  }

  lastCheckpoint(): CheckpointRecord | null {
    const sorted = [...this.#checkpoints].sort((a, b) => b.seq - a.seq);
    return sorted[0] === undefined ? null : { ...sorted[0] };
  }

  append(t: Tx, checkpoint: CheckpointRecord & { keyId: string }): void {
    this.#requireOpen(t);
    try {
      checkpointPayload(checkpoint);
    } catch {
      throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', 'point de contrôle mal formé');
    }
    if (checkpoint.signature.length === 0 || checkpoint.signature.length > MAX_SIGNATURE_LENGTH) {
      throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', 'signature absente ou trop longue');
    }
    const covered = this.#events.find((record) => record.seq === checkpoint.seq);
    const taken = this.#checkpoints.some((existing) => existing.seq === checkpoint.seq);
    if (covered?.hash !== checkpoint.hash || taken || !this.#auditKeys.has(checkpoint.keyId)) {
      throw new LockmasterError('AUDIT_CHECKPOINT_MISMATCH', 'point de contrôle étranger à la chaîne');
    }
    this.#checkpoints.push({ ...checkpoint });
  }
}
