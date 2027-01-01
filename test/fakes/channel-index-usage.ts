import { LockmasterError } from '#domain/errors.js';
import type { ChannelIndexUsage, IndexCandidate, IndexUsageQuery } from '#pipeline/index-budget.types.js';

/** Coûts des paquets d'un canal, en mémoire. */
export class FakeChannelIndexUsage implements ChannelIndexUsage {
  readonly #listed: { channelId: string; pkg: IndexCandidate }[] = [];

  list(channelId: string, pkg: IndexCandidate): void {
    this.#listed.push({ channelId, pkg });
  }

  usage({ channelId, packageArchs, budget, candidate }: IndexUsageQuery): number {
    const names = new Set<string>();
    let sum = 0;
    for (const { channelId: listedIn, pkg } of this.#listed) {
      if (listedIn !== channelId || !packageArchs.includes(pkg.arch) || pkg.packageId === candidate.packageId) continue;
      const cost = pkg.costs[budget.kind];
      if (cost === undefined) throw new LockmasterError('INDEX_COST_UNKNOWN', 'coût absent');
      sum += cost;
      if (cost > 0 && pkg.name !== candidate.name) names.add(pkg.name);
    }
    return budget.counting === 'sum' ? sum : names.size;
  }
}
