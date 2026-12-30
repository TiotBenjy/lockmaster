import type { DecisionTable } from '../schema.js';

// Types des décisions (docs/05 decision : append-only, 4 yeux par trigger). Le code est dans decisions.ts.

export type Verdict = DecisionTable['verdict'];
export type DecisionSource = DecisionTable['source'];

export interface NewDecision {
  id: string;
  packageId: string;
  verdict: Verdict;
  source: DecisionSource;
  /** Règle de politique déclenchante (source `policy`). */
  ruleId: string | null;
  /** Compte qui décide (source `human`). */
  actor: string | null;
  reason: string;
  now: number;
}
