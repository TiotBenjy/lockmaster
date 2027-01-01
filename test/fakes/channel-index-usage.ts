import { LockmasterError } from '#domain/errors.js';
import type { ChannelIndexUsage, IndexCandidate, IndexUsageQuery } from '#pipeline/index-budget.types.js';

/** Coûts des paquets d'un canal, en mémoire. */
export class FakeChannelIndexUsage implements ChannelIndexUsage {
  readonly #listed: { channelId: string; pkg: IndexCandidate }[] = [];

  list(channelId: string, pkg: IndexCandidate): void {
    this.#listed.push({ channelId, pkg });
  }

  usage(query: IndexUsageQuery): number {
    const neighbours = this.#neighbours(query);
    if (query.budget.counting === 'sum') return neighbours.reduce((sum, { cost }) => sum + cost, 0);
    const counted = neighbours.filter(({ name, cost }) => cost > 0 && name !== query.candidate.name);
    return new Set(counted.map(({ name }) => name)).size;
  }

  countsName(query: IndexUsageQuery): boolean {
    return this.#neighbours(query).some(({ name, cost }) => cost > 0 && name === query.candidate.name);
  }

  #neighbours({ channelId, packageArchs, budget, candidate }: IndexUsageQuery): { name: string; cost: number }[] {
    const inIndex = this.#listed.filter(
      (entry) =>
        entry.channelId === channelId &&
        packageArchs.includes(entry.pkg.arch) &&
        entry.pkg.packageId !== candidate.packageId,
    );
    return inIndex.map(({ pkg }) => {
      const cost = pkg.costs[budget.kind];
      if (cost === undefined) throw new LockmasterError('INDEX_COST_UNKNOWN', 'coût absent');
      return { name: pkg.name, cost };
    });
  }
}
