import type { Selectable } from 'kysely';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { WaiverTable } from '../schema.js';
import type { Tx } from '../tx.js';
import type { NewWaiver, WaiverRecord } from './waivers.types.js';

// Exceptions motivées et datées sur une vulnérabilité (docs/05 waiver, docs/04 §4). Une exception n'est
// jamais supprimée : elle expire ou elle est révoquée (revoked_at), ce qui garde sa trace.

function toRecord(row: Selectable<WaiverTable>): WaiverRecord {
  return {
    id: row.id,
    vulnId: row.vuln_id,
    packageName: row.package_name,
    repoId: row.repo_id,
    reason: row.reason,
    createdBy: row.created_by,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export function insertWaiver(t: Tx, waiver: NewWaiver): void {
  const row = {
    id: waiver.id,
    vuln_id: waiver.vulnId,
    package_name: waiver.packageName,
    repo_id: waiver.repoId,
    reason: waiver.reason,
    created_by: waiver.createdBy,
    expires_at: waiver.expiresAt,
    revoked_at: null,
  };
  run(t, qb.insertInto('waiver').values(row));
}

export function findWaiver(db: Db, id: string): WaiverRecord | undefined {
  const row = first(db, qb.selectFrom('waiver').selectAll().where('id', '=', id));
  if (row === undefined) return undefined;
  return toRecord(row);
}

/** Toutes les exceptions, les plus proches de leur expiration d'abord. */
export function listWaivers(db: Db): WaiverRecord[] {
  return all(db, qb.selectFrom('waiver').selectAll().orderBy('expires_at').orderBy('id')).map(toRecord);
}

/** Exceptions ni révoquées ni expirées à `now` (expires_at est le premier instant où elles ne valent plus). */
export function listActiveWaivers(db: Db, now: number): WaiverRecord[] {
  const query = qb
    .selectFrom('waiver')
    .selectAll()
    .where('revoked_at', 'is', null)
    .where('expires_at', '>', now)
    .orderBy('id');
  return all(db, query).map(toRecord);
}

/** Révoque une exception encore active ; rend faux si elle l'était déjà. */
export function revokeWaiver(t: Tx, id: string, now: number): boolean {
  const query = qb.updateTable('waiver').set({ revoked_at: now }).where('id', '=', id).where('revoked_at', 'is', null);
  return run(t, query).changes === 1;
}
