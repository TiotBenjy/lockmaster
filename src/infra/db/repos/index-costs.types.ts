import type { IndexCostKind } from '#domain/index-budget.types.js';

// Types des coûts d'index (docs/05 package_index_cost). Le code est dans index-costs.ts.

export interface ChannelCostQuery {
  readonly channelId: string;
  readonly packageArchs: readonly string[];
  readonly kind: IndexCostKind;
  /** Paquet jugé, jamais compté ; son nom est compté à part. */
  readonly candidate: { readonly packageId: string; readonly name: string };
  /** Compte aussi les paquets approuvés du dépôt qui attendent leur re-signature avant d'entrer dans un canal. */
  readonly includeAwaiting: boolean;
}

/** Coûts des paquets approuvés d'un canal, sans le candidat. */
export interface ChannelCosts {
  /** Paquets sans ce coût enregistré : au-delà de 0, les autres valeurs sont incomplètes. */
  readonly missing: number;
  readonly sum: number;
  /** Noms de coût non nul, sans celui du candidat. */
  readonly otherNames: number;
  /** Autres versions du candidat de coût non nul. */
  readonly sameName: number;
}
