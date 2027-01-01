import { sql } from 'kysely';
import type { IndexCostKind, IndexCosts } from '#domain/index-budget.types.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { ChannelCostQuery, ChannelCosts } from './index-costs.types.js';

// Coûts des paquets pour les index qui les listent (docs/04 §3.1, docs/05 package_index_cost).

/** Enregistre les coûts d'un paquet ; ceux d'une analyse précédente sont remplacés. */
export function recordIndexCosts(t: Tx, packageId: string, costs: IndexCosts): void {
  for (const [kind, cost] of Object.entries(costs) as [IndexCostKind, number][]) {
    const query = qb
      .insertInto('package_index_cost')
      .values({ package_id: packageId, kind, cost })
      .onConflict((conflict) => conflict.columns(['package_id', 'kind']).doUpdateSet({ cost }));
    run(t, query);
  }
}

/** Coûts enregistrés ; un coût absent est inconnu. */
export function findIndexCosts(db: Db, packageId: string): IndexCosts {
  const query = qb.selectFrom('package_index_cost').select(['kind', 'cost']).where('package_id', '=', packageId);
  return Object.fromEntries(all(db, query).map(({ kind, cost }) => [kind, cost]));
}

/** Paquets du dépôt approuvés ou en revue auxquels manque l'un de ces coûts : reçus avant leur enregistrement. */
export function packagesWithoutCosts(db: Db, repoId: string, kinds: readonly IndexCostKind[]): string[] {
  const query = qb
    .selectFrom('package_version as p')
    .select('p.id')
    .where('p.repo_id', '=', repoId)
    .where('p.state', 'in', ['approved', 'pending_review'])
    .where(
      (eb) =>
        eb
          .selectFrom('package_index_cost as c')
          .select((count) => count.fn.countAll<number>().as('known'))
          .whereRef('c.package_id', '=', 'p.id')
          .where('c.kind', 'in', kinds),
      '<',
      kinds.length,
    )
    .orderBy('p.id');
  return all(db, query).map((row) => row.id);
}

const listedPackages = (channelId: string) =>
  qb.selectFrom('channel_entry').select('package_id').where('channel_id', '=', channelId);

/** Même condition qu'isResignaturePending (resignature.ts). */
const awaitingResignature = qb
  .selectFrom('package_resignature')
  .select('package_id')
  .where((eb) => eb.or([eb('completed_at', 'is', null), eb('requested_at', '>', eb.ref('completed_at'))]));

export function channelCosts(db: Db, query: ChannelCostQuery): ChannelCosts {
  const { channelId, packageArchs, kind, candidate, includeAwaiting } = query;
  const { name, packageId } = candidate;
  const totals = qb
    .selectFrom('package_version as p')
    .leftJoin('package_index_cost as c', (join) => join.onRef('c.package_id', '=', 'p.id').on('c.kind', '=', kind))
    .select([
      sql<number>`count(*) - count(c.cost)`.as('missing'),
      sql<number>`coalesce(sum(c.cost), 0)`.as('sum'),
      sql<number>`count(DISTINCT CASE WHEN c.cost > 0 AND p.name <> ${name} THEN p.name END)`.as('otherNames'),
      sql<number>`count(CASE WHEN c.cost > 0 AND p.name = ${name} THEN 1 END)`.as('sameName'),
    ])
    .where('p.repo_id', '=', qb.selectFrom('channel').select('repo_id').where('id', '=', channelId))
    .where('p.state', '=', 'approved')
    .where('p.arch', 'in', packageArchs)
    .where('p.id', '<>', packageId)
    .where((eb) => {
      const isListed = eb('p.id', 'in', listedPackages(channelId));
      if (!includeAwaiting) return isListed;
      return eb.or([isListed, eb('p.id', 'in', awaitingResignature)]);
    });
  return first(db, totals) ?? { missing: 0, sum: 0, otherNames: 0, sameName: 0 };
}
