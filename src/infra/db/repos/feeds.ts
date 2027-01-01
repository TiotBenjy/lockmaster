import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { EpssRow, FeedStateRecord, KevRow, VulnEnrichment } from './feeds.types.js';

// Tables des flux KEV et EPSS (docs/04 §6, docs/05). Le remplacement se fait dans la transaction de
// l'appelant : vider puis réinsérer, par lots. En WAL, les lecteurs voient l'ancienne table jusqu'au
// commit, ce qui vaut l'échange avec une table temporaire, sans DDL.

/** Lignes par instruction INSERT : 500 x 4 paramètres, loin de la limite de SQLite. */
const BATCH_ROWS = 500;
/** Identifiants par requête IN. */
const LOOKUP_BATCH = 500;
/** Identifiant CVE, comme l'admettent les flux KEV et EPSS à leur chargement (scan/feeds/feed-format.ts). */
const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;

function* batches<T>(rows: readonly T[], size: number): Generator<T[]> {
  for (let start = 0; start < rows.length; start += size) yield rows.slice(start, start + size);
}

export function feedState(db: Db, name: string): FeedStateRecord | undefined {
  const row = first(db, qb.selectFrom('feed_state').selectAll().where('name', '=', name));
  if (row === undefined) return undefined;
  return { name: row.name, version: row.version, fetchedAt: row.fetched_at, sha256: row.sha256 };
}

export function putFeedState(t: Tx, state: FeedStateRecord): void {
  const values = { version: state.version, fetched_at: state.fetchedAt, sha256: state.sha256 };
  run(
    t,
    qb
      .insertInto('feed_state')
      .values({ name: state.name, ...values })
      .onConflict((conflict) => conflict.column('name').doUpdateSet(values)),
  );
}

export function countKev(db: Db): number {
  return (
    first(
      db,
      qb.selectFrom('kev').select((eb) => eb.fn.countAll<number>().as('count')),
    )?.count ?? 0
  );
}

export function countEpss(db: Db): number {
  return (
    first(
      db,
      qb.selectFrom('epss').select((eb) => eb.fn.countAll<number>().as('count')),
    )?.count ?? 0
  );
}

export function replaceKev(t: Tx, rows: readonly KevRow[]): void {
  run(t, qb.deleteFrom('kev'));
  for (const batch of batches(rows, BATCH_ROWS)) {
    const values = batch.map((row) => ({
      cve_id: row.cveId,
      date_added: row.dateAdded,
      due_date: row.dueDate,
      ransomware: row.ransomware ? 1 : 0,
    }));
    run(t, qb.insertInto('kev').values(values));
  }
}

export function replaceEpss(t: Tx, rows: readonly EpssRow[]): void {
  run(t, qb.deleteFrom('epss'));
  for (const batch of batches(rows, BATCH_ROWS)) {
    const values = batch.map((row) => ({ cve_id: row.cveId, score: row.score, percentile: row.percentile }));
    run(t, qb.insertInto('epss').values(values));
  }
}

/** Vrai si le flux a été lu avec succès (contenu nouveau ou inchangé) à `freshSince` ou après. */
function isFresh(db: Db, name: string, freshSince: number): boolean {
  const fetchedAt = feedState(db, name)?.fetchedAt ?? null;
  return fetchedAt !== null && fetchedAt >= freshSince;
}

/**
 * KEV et EPSS des vulnérabilités demandées. Un flux jamais lu, ou pas relu depuis `freshSince`, ne vaut
 * rien : appartenance à KEV et scores EPSS sont alors inconnus (`null`), jamais « absent ».
 */
export function vulnEnrichment(db: Db, cveIds: readonly string[], freshSince: number): Map<string, VulnEnrichment> {
  const kevFresh = isFresh(db, 'kev', freshSince);
  const epssFresh = isFresh(db, 'epss', freshSince);
  const inKev = new Set<string>();
  const scores = new Map<string, { score: number; percentile: number }>();
  const unique = [...new Set(cveIds)];
  for (const batch of batches(unique, LOOKUP_BATCH)) {
    for (const row of all(db, qb.selectFrom('kev').select('cve_id').where('cve_id', 'in', batch))) {
      inKev.add(row.cve_id);
    }
    const epssRows = all(db, qb.selectFrom('epss').selectAll().where('cve_id', 'in', batch));
    for (const row of epssRows) scores.set(row.cve_id, { score: row.score, percentile: row.percentile });
  }
  const enrichment = new Map<string, VulnEnrichment>();
  for (const cveId of unique) {
    // KEV et EPSS sont indexés par CVE : sur un avis sans CVE (TEMP-, ALAS-, FEDORA-...), absent des deux
    // catalogues n'apprend rien, le fait reste inconnu (docs/04 §2.4).
    if (!CVE_ID.test(cveId)) {
      enrichment.set(cveId, { inKev: null, epss: null, epssPercentile: null });
      continue;
    }
    const score = epssFresh ? scores.get(cveId) : undefined;
    enrichment.set(cveId, {
      inKev: kevFresh ? inKev.has(cveId) : null,
      epss: score?.score ?? null,
      epssPercentile: score?.percentile ?? null,
    });
  }
  return enrichment;
}
