import { describe, expect, it } from 'vitest';
import type { IntegrityRuleId } from '#domain/policy.types.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { INTEGRITY_RULE_IDS } from '#domain/policy-values.js';
import { replayedIntegrityFacts } from '#domain/rematch.js';
import { facts } from '#test/fixtures/policy.js';

// Re-matching quotidien (docs/04 §5) : ce qui compte comme une aggravation à notifier, et les règles
// intégrées rejouées telles qu'évaluées à l'approbation (aucun binaire relu).

/** Règles intégrées recalculées au re-matching, jamais rejouées : elles ont leur propre fait. */
const RECOMPUTED: readonly IntegrityRuleId[] = ['maintainer-scripts', 'distro-eol', 'name-not-owned'];
const REPLAYED = INTEGRITY_RULE_IDS.filter((id) => !RECOMPUTED.includes(id));
const NONE = { allowMaintainerScripts: false };

function triggeredBy(ruleIds: readonly string[] | null): string[] {
  const recomputed = { hasMaintainerScripts: false, distroEndOfLife: false, nameAllowed: true };
  const subject = facts({ ...replayedIntegrityFacts(ruleIds), ...recomputed });
  return integrityMatches(subject, NONE).map((match) => match.ruleId);
}

describe('replayedIntegrityFacts', () => {
  it('ne déclenche aucune règle intégrée si aucune ne l était à l admission', () => {
    expect(triggeredBy([])).toEqual([]);
  });

  it.each(REPLAYED)('redéclenche %s, et elle seule', (ruleId) => {
    expect(triggeredBy([ruleId])).toEqual([ruleId]);
  });

  it('ignore les règles du document et les règles recalculées', () => {
    expect(triggeredBy(['kev', 'default', ...RECOMPUTED])).toEqual([]);
  });

  it('tient pour inconnus tous les faits quand le résumé d admission est illisible', () => {
    expect(triggeredBy(null)).toEqual(REPLAYED);
  });
});
