import type { Selectable } from 'kysely';
import type { Db } from '../db/connection.js';
import { all, qb } from '../db/query.js';
import type { AuditCheckpointTable, AuditEventTable } from '../db/schema.js';
import { LockmasterError } from '../domain/errors.js';
import { MAX_AUDIT_PAGE } from './types.js';

// Lecture par tranches des lignes d'audit TELLES QUE STOCKÉES (vérification, export) : aucune conversion,
// pour que le hachage se recalcule sur les colonnes réelles et qu'une ligne altérée reste visible comme
// telle. Mémoire bornée par la taille de tranche, quelle que soit la longueur de la chaîne.

export type StoredEvent = Selectable<AuditEventTable>;
export type StoredCheckpoint = Selectable<AuditCheckpointTable>;

export const DEFAULT_PAGE_SIZE = 500;

export function validPageSize(pageSize: number): boolean {
  return Number.isSafeInteger(pageSize) && pageSize >= 1 && pageSize <= MAX_AUDIT_PAGE;
}

export function requirePageSize(pageSize: number, code: string): void {
  if (!validPageSize(pageSize)) {
    throw new LockmasterError(code, `taille de tranche invalide (1 à ${MAX_AUDIT_PAGE})`);
  }
}

/** Entrées de numéro croissant, par tranches de `pageSize`. */
export function* storedEventPages(db: Db, pageSize: number): Generator<StoredEvent[]> {
  let afterSeq = 0;
  for (;;) {
    const query = qb.selectFrom('audit_event').selectAll().where('seq', '>', afterSeq).orderBy('seq').limit(pageSize);
    const rows = all(db, query);
    const last = rows.at(-1);
    if (last === undefined) return;
    yield rows;
    afterSeq = last.seq;
  }
}

/** Points de contrôle de numéro croissant, lus par tranches, consultables un à un. */
export class StoredCheckpointCursor {
  readonly #db: Db;
  readonly #pageSize: number;
  #buffer: StoredCheckpoint[] = [];
  #afterSeq = 0;
  #exhausted = false;

  constructor(db: Db, pageSize: number) {
    this.#db = db;
    this.#pageSize = pageSize;
  }

  peek(): StoredCheckpoint | undefined {
    if (this.#buffer.length === 0 && !this.#exhausted) {
      const query = qb
        .selectFrom('audit_checkpoint')
        .selectAll()
        .where('seq', '>', this.#afterSeq)
        .orderBy('seq')
        .limit(this.#pageSize);
      this.#buffer = all(this.#db, query);
      const last = this.#buffer.at(-1);
      if (last === undefined) this.#exhausted = true;
      else this.#afterSeq = last.seq;
    }
    return this.#buffer[0];
  }

  shift(): StoredCheckpoint | undefined {
    const next = this.peek();
    this.#buffer.shift();
    return next;
  }
}
