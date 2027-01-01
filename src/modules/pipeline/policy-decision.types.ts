// Types de ce que le pipeline et le re-matching écrivent d'une évaluation. Le code est dans policy-decision.ts.

/** Contexte des lignes `finding` d'une analyse CVE. */
export interface FindingRowsContext {
  readonly scanRunId: string;
  readonly packageId: string;
  /** Date de première apparition de la vulnérabilité pour ce paquet. */
  readonly firstSeen: (vulnId: string) => number;
}
