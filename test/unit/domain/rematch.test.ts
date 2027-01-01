import { describe, expect, it } from 'vitest';
import type { IntegrityRuleId, PolicyVerdict, RuleMatch } from '#domain/policy.types.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { INTEGRITY_RULE_IDS } from '#domain/policy-values.js';
import { isBlockingEscalation, replayedIntegrityFacts, unacceptedRules } from '#domain/rematch.js';
import { facts } from '#test/fixtures/policy.js';

// Re-matching quotidien (docs/04 §5) : ce qui compte comme une aggravation à notifier, et les règles
// intégrées rejouées telles qu'évaluées à l'admission (aucun binaire relu).

describe('isBlockingEscalation', () => {
  const escalations: [PolicyVerdict | null, PolicyVerdict][] = [
    ['allow', 'review'],
    ['allow', 'block'],
    ['warn', 'review'],
    ['warn', 'block'],
    ['review', 'block'],
    [null, 'review'],
    [null, 'block'],
  ];
  it.each(escalations)('%s -> %s est une aggravation', (previous, next) => {
    expect(isBlockingEscalation(previous, next)).toBe(true);
  });

  const others: [PolicyVerdict | null, PolicyVerdict][] = [
    ['allow', 'allow'],
    ['allow', 'warn'],
    ['warn', 'allow'],
    ['review', 'review'],
    ['block', 'block'],
    ['block', 'review'],
    ['review', 'allow'],
    ['block', 'warn'],
    [null, 'allow'],
    [null, 'warn'],
  ];
  it.each(others)('%s -> %s n est pas une aggravation', (previous, next) => {
    expect(isBlockingEscalation(previous, next)).toBe(false);
  });
});

/** Règles intégrées recalculées au re-matching, jamais rejouées : elles ont leur propre fait. */
const RECOMPUTED: readonly IntegrityRuleId[] = ['maintainer-scripts', 'distro-eol'];
const REPLAYED = INTEGRITY_RULE_IDS.filter((id) => !RECOMPUTED.includes(id));
const NONE = { allowMaintainerScripts: false };

function triggeredBy(ruleIds: readonly string[] | null): string[] {
  const subject = facts({ ...replayedIntegrityFacts(ruleIds), hasMaintainerScripts: false, distroEndOfLife: false });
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

describe('unacceptedRules', () => {
  const kev: RuleMatch = { ruleId: 'kev', verdict: 'block', vulnIds: ['CVE-2027-0001', 'CVE-2027-0002'] };
  const high: RuleMatch = { ruleId: 'high', verdict: 'warn', vulnIds: ['CVE-2027-0003'] };
  const newName: RuleMatch = { ruleId: 'new-name', verdict: 'review', vulnIds: [] };

  it('rend les couples règle-vulnérabilité de niveau review ou block absents des règles acceptées', () => {
    const accepted = [{ ruleId: 'kev', vulnIds: ['CVE-2027-0001'] }, { ruleId: 'new-name', vulnIds: [] }];
    expect(unacceptedRules([kev, high, newName], accepted)).toEqual([{ ruleId: 'kev', vulnIds: ['CVE-2027-0002'] }]);
  });

  it('ignore les règles qui laissent le paquet publiable (allow, warn)', () => {
    expect(unacceptedRules([high], [])).toEqual([]);
  });

  it('compte une règle sans vulnérabilité absente des règles acceptées', () => {
    expect(unacceptedRules([newName], [{ ruleId: 'kev', vulnIds: [] }])).toEqual([{ ruleId: 'new-name', vulnIds: [] }]);
  });

  it('tient tout pour nouveau si les règles acceptées sont illisibles', () => {
    expect(unacceptedRules([kev, newName], null)).toEqual([
      { ruleId: 'kev', vulnIds: kev.vulnIds },
      { ruleId: 'new-name', vulnIds: [] },
    ]);
  });

  it('compare les identifiants sans casse, comme les waivers', () => {
    expect(unacceptedRules([kev], [{ ruleId: 'kev', vulnIds: ['cve-2027-0001', 'cve-2027-0002'] }])).toEqual([]);
  });
});
