import type { Db } from '#db/connection.js';
import { channelCosts } from '#db/repos/index-costs.js';
import type { ChannelCosts } from '#db/repos/index-costs.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { ChannelIndexUsage, CountedPackages, IndexUsageQuery } from './index-budget.types.js';

/** Coûts enregistrés en base. Lus dans la transaction de l'entrée au canal, ils ne changent pas avant elle. */
export class ChannelCostUsage implements ChannelIndexUsage {
  readonly #db: Db;
  readonly #counted: CountedPackages;

  constructor(db: Db, counted: CountedPackages) {
    this.#db = db;
    this.#counted = counted;
  }

  usage(query: IndexUsageQuery): number {
    const { sum, otherNames } = this.#costs(query);
    return query.budget.counting === 'sum' ? sum : otherNames;
  }

  countsName(query: IndexUsageQuery): boolean {
    return this.#costs(query).sameName > 0;
  }

  #costs({ channelId, packageArchs, budget, candidate }: IndexUsageQuery): ChannelCosts {
    const { kind } = budget;
    const includeAwaiting = this.#counted === 'listed-and-awaiting';
    const costs = channelCosts(this.#db, { channelId, packageArchs, kind, candidate, includeAwaiting });
    if (costs.missing === 0) return costs;
    throw new LockmasterError('INDEX_COST_UNKNOWN', `coût ${kind} inconnu pour ${costs.missing} paquet(s) du canal`);
  }
}
