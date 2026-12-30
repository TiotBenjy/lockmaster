import { qb, run } from '../query.js';
import type { Tx } from '../tx.js';
import type { NewDecision } from './decisions.types.js';

// Décisions de politique et humaines (docs/05 decision). La table est append-only ; les triggers
// decision_four_eyes et decision_human_reason refusent l'auto-approbation et une justification absente.

export function insertDecision(t: Tx, decision: NewDecision): void {
  const row = {
    id: decision.id,
    package_id: decision.packageId,
    verdict: decision.verdict,
    source: decision.source,
    rule_id: decision.ruleId,
    actor: decision.actor,
    reason: decision.reason,
    created_at: decision.now,
  };
  run(t, qb.insertInto('decision').values(row));
}
