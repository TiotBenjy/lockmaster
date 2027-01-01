import type { PolicyCouple } from '#domain/policy-couples.types.js';
import type { Db } from '../connection.js';
import { all, qb, run } from '../query.js';
import type { Tx } from '../tx.js';

// Couples règle-vulnérabilité d'une évaluation de la politique (docs/05 policy_match, docs/04 §5), écrits avec
// son scan_run `policy` par le pipeline et le re-matching. Une règle de paquet est rangée sous une
// vulnérabilité vide.

function bitOf(value: boolean): 0 | 1 {
  if (value) return 1;
  return 0;
}

/** Lignes par instruction : 5 paramètres chacune, loin de la limite de variables de SQLite. */
const ROWS_PER_INSERT = 500;

export function insertPolicyMatches(t: Tx, scanRunId: string, couples: readonly PolicyCouple[]): void {
  const rows = couples.map((couple) => ({
    scan_run_id: scanRunId,
    rule_id: couple.ruleId,
    vuln_id: couple.vulnId ?? '',
    verdict: couple.verdict,
    certain: bitOf(couple.certain),
  }));
  for (let start = 0; start < rows.length; start += ROWS_PER_INSERT) {
    run(t, qb.insertInto('policy_match').values(rows.slice(start, start + ROWS_PER_INSERT)));
  }
}

export function policyMatchesOf(db: Db, scanRunId: string): PolicyCouple[] {
  const query = qb
    .selectFrom('policy_match')
    .select(['rule_id', 'vuln_id', 'verdict', 'certain'])
    .where('scan_run_id', '=', scanRunId)
    .orderBy('rule_id')
    .orderBy('vuln_id');
  return all(db, query).map((row) => ({
    ruleId: row.rule_id,
    vulnId: row.vuln_id === '' ? null : row.vuln_id,
    verdict: row.verdict,
    certain: row.certain === 1,
  }));
}
