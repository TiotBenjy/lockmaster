import type { PolicyVerdict } from './policy.types.js';

// Types des couples règle-vulnérabilité d'une évaluation (docs/04 §5). Le code est dans policy-couples.ts.

/** Verdict d'un couple qui retiendrait le paquet. */
export type CoupleVerdict = Extract<PolicyVerdict, 'review' | 'block'>;

/** Couple d'une évaluation qui retiendrait le paquet (verdict `review` ou `block`). */
export interface PolicyCouple {
  ruleId: string;
  /** null : règle de paquet (intégrée, ou du document sans condition sur les vulnérabilités). */
  vulnId: string | null;
  verdict: CoupleVerdict;
  /** Établi par des faits connus ; faux si la règle ne tient, pour ce couple, qu'à un fait inconnu. */
  certain: boolean;
}
