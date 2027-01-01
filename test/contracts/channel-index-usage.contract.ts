import { describe, expect, it } from 'vitest';
import type { IndexCosts } from '#domain/index-budget.types.js';
import type { ChannelIndexUsage, IndexCandidate } from '#pipeline/index-budget.types.js';

/** Ce que fournit la fabrique : l'implémentation, et de quoi placer un paquet publiable dans un canal. */
export interface ChannelIndexUsageHarness {
  readonly usage: ChannelIndexUsage;
  /** Canaux connus de l'implémentation : `canal-a` et `canal-b`. */
  list(channelId: string, pkg: IndexCandidate): void;
}

const SUM = { kind: 'apk-resolution', counting: 'sum' } as const;
const NAMES = { kind: 'apk-directoryless', counting: 'distinct-names' } as const;
const CANDIDATE = { packageId: 'candidat', name: 'acme-candidat' };

export function describeChannelIndexUsageContract(create: () => ChannelIndexUsageHarness): void {
  describe('contrat ChannelIndexUsage', () => {
    let counter = 0;
    const pkg = (name: string, costs: IndexCosts, arch = 'x86_64'): IndexCandidate => {
      counter += 1;
      const packageId = `liste-${counter}`;
      return { packageId, name, arch, costs: { 'apk-resolution': 0, 'apk-directoryless': 0, ...costs } };
    };
    const query = { channelId: 'canal-a', packageArchs: ['x86_64', 'noarch'], candidate: CANDIDATE };

    it('rend 0 pour un canal vide', () => {
      const { usage } = create();
      expect(usage.usage({ ...query, budget: SUM })).toBe(0);
      expect(usage.usage({ ...query, budget: NAMES })).toBe(0);
    });

    it('additionne chaque version listée, dans les seules architectures et le seul canal demandés', () => {
      const { usage, list } = create();
      list('canal-a', pkg('acme-a', { 'apk-resolution': 10 }));
      list('canal-a', pkg('acme-a', { 'apk-resolution': 20 }));
      list('canal-a', pkg('acme-b', { 'apk-resolution': 400 }, 'noarch'));
      list('canal-a', pkg('acme-c', { 'apk-resolution': 8000 }, 'aarch64'));
      list('canal-b', pkg('acme-d', { 'apk-resolution': 8000 }));
      expect(usage.usage({ ...query, budget: SUM })).toBe(430);
    });

    it('compte une fois un nom, quel que soit le nombre de ses versions, et ignore un coût nul', () => {
      const { usage, list } = create();
      for (const name of ['acme-a', 'acme-a', 'acme-b']) list('canal-a', pkg(name, { 'apk-directoryless': 1 }));
      list('canal-a', pkg('acme-c', {}));
      expect(usage.usage({ ...query, budget: NAMES })).toBe(2);
    });

    it('exclut le candidat d une somme, et les autres versions de son nom d un compte de noms', () => {
      const { usage, list } = create();
      const costs = { 'apk-resolution': 5, 'apk-directoryless': 1 };
      list('canal-a', { ...pkg(CANDIDATE.name, costs), packageId: CANDIDATE.packageId });
      list('canal-a', pkg(CANDIDATE.name, costs));
      expect(usage.usage({ ...query, budget: SUM })).toBe(5);
      expect(usage.usage({ ...query, budget: NAMES })).toBe(0);
    });

    it('dit si le nom du candidat est déjà compté, par une autre version dans ces architectures', () => {
      const { usage, list } = create();
      const costs = { 'apk-directoryless': 1 };
      const counts = () => usage.countsName({ ...query, budget: NAMES });
      list('canal-a', { ...pkg(CANDIDATE.name, costs), packageId: CANDIDATE.packageId });
      list('canal-a', pkg(CANDIDATE.name, {}));
      list('canal-a', pkg(CANDIDATE.name, costs, 'aarch64'));
      list('canal-b', pkg(CANDIDATE.name, costs));
      expect(counts()).toBe(false);
      list('canal-a', pkg(CANDIDATE.name, costs));
      expect(counts()).toBe(true);
    });

    it('refuse de compter un paquet listé dont le coût n est pas enregistré', () => {
      const { usage, list } = create();
      list('canal-a', { packageId: 'sans-cout', name: 'acme-a', arch: 'x86_64', costs: {} });
      const unknown = expect.objectContaining({ code: 'INDEX_COST_UNKNOWN' });
      expect(() => usage.usage({ ...query, budget: SUM })).toThrow(unknown);
      expect(() => usage.usage({ ...query, budget: NAMES })).toThrow(unknown);
      expect(() => usage.countsName({ ...query, budget: NAMES })).toThrow(unknown);
    });
  });
}
