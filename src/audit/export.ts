import { once } from 'node:events';
import type { Writable } from 'node:stream';
import type { Db } from '../db/connection.js';
import {
  DEFAULT_PAGE_SIZE,
  requirePageSize,
  type StoredCheckpoint,
  type StoredEvent,
  storedCheckpointPages,
  storedEventPages,
} from './stored-rows.js';

// Export JSONL de l'audit (docs/05 §Export de l'audit, `lockmaster audit export`, GET /audit/export) :
// une ligne par entrée telle que stockée, de numéro croissant, puis une ligne par point de contrôle.
// `details` reste le texte canonique stocké, pour qu'un tiers recalcule chaque hachage avec la formule
// publiée sans dépendre de ce code. Lecture par tranches et attente de `drain` : mémoire bornée.
// Code d'erreur des options : AUDIT_EXPORT_OPTIONS.

export interface ExportAuditOptions {
  /** Lignes lues par tranche (1 à 1000, 500 par défaut). */
  pageSize?: number;
  signal?: AbortSignal;
}

const eventLine = (row: StoredEvent) =>
  JSON.stringify({
    type: 'event',
    seq: row.seq,
    at: row.at,
    actor: row.actor,
    ip: row.ip,
    action: row.action,
    target: row.target,
    details: row.details,
    prev_hash: row.prev_hash,
    hash: row.hash,
  });

const checkpointLine = (row: StoredCheckpoint) =>
  JSON.stringify({
    type: 'checkpoint',
    seq: row.seq,
    hash: row.hash,
    at: row.at,
    key_id: row.key_id,
    signature: row.signature,
  });

/** Écrit un bloc de lignes ; attend que la destination se vide (ou échoue, ou que l'export soit annulé). */
async function writeLines(out: Writable, lines: string[], signal: AbortSignal | undefined): Promise<void> {
  signal?.throwIfAborted();
  if (!out.write(`${lines.join('\n')}\n`)) {
    await once(out, 'drain', signal === undefined ? {} : { signal });
  }
}

/** Exporte toute la chaîne d'audit de `db` vers `out` ; rend le nombre de lignes de chaque type. */
export async function exportAuditJsonl(
  db: Db,
  out: Writable,
  options: ExportAuditOptions = {},
): Promise<{ events: number; checkpoints: number }> {
  const pageSize = options.pageSize ?? DEFAULT_PAGE_SIZE;
  requirePageSize(pageSize, 'AUDIT_EXPORT_OPTIONS');
  const { signal } = options;
  let events = 0;
  for (const page of storedEventPages(db, pageSize)) {
    await writeLines(out, page.map(eventLine), signal);
    events += page.length;
  }
  let checkpoints = 0;
  for (const page of storedCheckpointPages(db, pageSize)) {
    await writeLines(out, page.map(checkpointLine), signal);
    checkpoints += page.length;
  }
  signal?.throwIfAborted();
  return { events, checkpoints };
}
