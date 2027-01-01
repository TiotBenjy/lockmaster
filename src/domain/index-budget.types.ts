// Budgets d'un canal (docs/09 §M5) : ce que les paquets d'un même index coûtent ensemble à chaque client. Un paquet
// seul est borné dès sa lecture ; ces coûts-là s'additionnent.

/**
 * - `apk-resolution` : paires `depend` x `provides`, payées par chaque commande apk ;
 * - `apk-directoryless` : 1 pour un paquet sans ligne `F:`, dont les lignes s'accumulent dans la base du client ;
 * - `rpm-index-bytes` : octets décompressés de primary.xml et filelists.xml, relus par dnf.
 */
export type IndexCostKind = 'apk-resolution' | 'apk-directoryless' | 'rpm-index-bytes';

/** Coûts d'un paquet, propres à son format ; aucun pour un format sans budget. */
export type IndexCosts = Readonly<Partial<Record<IndexCostKind, number>>>;

export interface IndexBudget {
  readonly kind: IndexCostKind;
  readonly limit: number;
  /**
   * `sum` : chaque version listée compte. `distinct-names` : un client n'installe qu'une version d'un nom, qui compte
   * donc une fois, quel que soit le nombre de ses versions dans le canal.
   */
  readonly counting: 'sum' | 'distinct-names';
}
