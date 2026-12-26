import { once } from 'node:events';
import type { Writable } from 'node:stream';
import type { Db } from '../db/connection.js';
import { LockmasterError } from '../domain/errors.js';
import {
  DEFAULT_PAGE_SIZE,
  requirePageSize,
  type StoredCheckpoint,
  type StoredEvent,
  storedCheckpointPages,
  storedEventPages,
} from './stored-rows.js';

// Export JSONL de l'audit (docs/05 §Export et vérification de l'audit, `lockmaster audit export`,
// GET /audit/export) : une ligne par entrée telle que stockée, de numéro croissant, puis une ligne par
// point de contrôle. `details` reste le texte canonique stocké, pour qu'un tiers recalcule chaque hachage
// avec la formule publiée sans dépendre de ce code. Lecture par tranches et attente de `drain` : mémoire
// bornée. Codes d'erreur : AUDIT_EXPORT_OPTIONS (options), AUDIT_EXPORT_DESTINATION (destination détruite
// ou terminée avant la fin de l'export, sans erreur à propager).

export interface ExportAuditOptions {
  /** Lignes lues par tranche (1 à 1000, 500 par défaut). */
  pageSize?: number;
  signal?: AbortSignal;
}

// U+2028, U+2029 et U+0085 (NEL) : JSON.stringify les laisse bruts, or des lecteurs de lignes les prennent
// pour une fin de ligne. Échappés en sortie, défense en profondeur (le JSON relu est identique).
const LINE_BREAKERS = /[\u2028\u2029\u0085]/g;
const escapeLineBreakers = (line: string) =>
  line.replace(LINE_BREAKERS, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);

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

const destinationGone = () =>
  new LockmasterError('AUDIT_EXPORT_DESTINATION', "destination de l'export fermée avant la fin");

/** Attend `drain` ; une fermeture sans erreur l'interrompt (sinon l'attente ne finirait jamais). */
async function drainOrClose(out: Writable, signal: AbortSignal | undefined): Promise<void> {
  const settled = new AbortController();
  const listening = signal === undefined ? settled.signal : AbortSignal.any([signal, settled.signal]);
  const drained = once(out, 'drain', { signal: listening }).then(() => true);
  const closed = once(out, 'close', { signal: listening }).then(() => false);
  // La promesse perdante est rejetée par l'annulation finale : rejet attendu, pas une erreur non gérée.
  drained.catch(() => {});
  closed.catch(() => {});
  try {
    if (!(await Promise.race([drained, closed]))) throw destinationGone();
  } finally {
    settled.abort();
  }
}

/** Écrit un bloc de lignes ; attend que la destination se vide (ou échoue, se ferme, ou l'export soit annulé). */
async function writeLines(out: Writable, lines: string[], signal: AbortSignal | undefined): Promise<void> {
  signal?.throwIfAborted();
  if (out.destroyed || out.writableEnded) throw destinationGone();
  if (!out.write(`${lines.map(escapeLineBreakers).join('\n')}\n`)) await drainOrClose(out, signal);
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
  let lastSeq = 0;
  for (const page of storedEventPages(db, pageSize)) {
    await writeLines(out, page.map(eventLine), signal);
    events += page.length;
    lastSeq = page.at(-1)?.seq ?? lastSeq;
  }
  // Lecture hors transaction, pendant que serve écrit : un point de contrôle ajouté après la dernière
  // entrée lue la couvre sans qu'elle soit dans l'export (fausse troncature pour un vérificateur tiers).
  let checkpoints = 0;
  for (const page of storedCheckpointPages(db, pageSize)) {
    const covered = page.filter((checkpoint) => checkpoint.seq <= lastSeq);
    if (covered.length > 0) await writeLines(out, covered.map(checkpointLine), signal);
    checkpoints += covered.length;
    if (covered.length < page.length) break;
  }
  signal?.throwIfAborted();
  return { events, checkpoints };
}
