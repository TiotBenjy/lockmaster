import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { IndexBudget, IndexCosts } from '#domain/index-budget.types.js';

// Types du contrôle des budgets d'un canal. Le code est dans index-budget.ts.

/** Paquet candidat à l'entrée dans un canal, à l'admission ou à la promotion. */
export interface IndexCandidate {
  readonly packageId: string;
  readonly name: string;
  readonly arch: string;
  readonly costs: IndexCosts;
}

export interface TargetChannel {
  readonly id: string;
  readonly name: string;
  readonly repo: Pick<RepositoryRecord, 'format' | 'archs'>;
}

/** Ce que coûtent déjà les paquets d'un index, sans le candidat. */
export interface IndexUsageQuery {
  readonly channelId: string;
  /** Architectures des paquets listés dans l'index : la sienne et « toutes architectures ». */
  readonly packageArchs: readonly string[];
  readonly budget: Pick<IndexBudget, 'kind' | 'counting'>;
  /** Exclu du compte : le paquet lui-même pour une somme, toutes les versions de son nom pour un compte de noms. */
  readonly candidate: Pick<IndexCandidate, 'packageId' | 'name'>;
}

/** Coûts enregistrés des paquets publiables d'un canal. */
export interface ChannelIndexUsage {
  /** Lève INDEX_COST_UNKNOWN si un paquet listé n'a pas ce coût enregistré : un total faux laisserait passer. */
  usage(query: IndexUsageQuery): number;
}

/** Premier budget que le candidat ferait dépasser. */
export interface IndexBudgetOverrun {
  readonly budget: IndexBudget;
  readonly channel: string;
  /** Architecture de l'index qui déborde. */
  readonly arch: string;
  /** Total des paquets déjà listés, sans le candidat. */
  readonly used: number;
  readonly cost: number;
}
