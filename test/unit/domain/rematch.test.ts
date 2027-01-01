import { describe, expect, it } from 'vitest';
import type { IntegrityRuleId, RuleMatch } from '#domain/policy.types.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { INTEGRITY_RULE_IDS } from '#domain/policy-values.js';
import { hasCertainMotive, replayedIntegrityFacts, unacceptedRules } from '#domain/rematch.js';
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

describe('unacceptedRules', () => {
  const kev: RuleMatch = { ruleId: 'kev', verdict: 'block', vulnIds: ['CVE-2027-0001', 'CVE-2027-0002'] };
  const high: RuleMatch = { ruleId: 'high', verdict: 'warn', vulnIds: ['CVE-2027-0003'] };
  const newName: RuleMatch = { ruleId: 'new-name', verdict: 'review', vulnIds: [] };

  it('rend les couples règle-vulnérabilité de niveau review ou block absents des règles acceptées', () => {
    const accepted = [
      { ruleId: 'kev', vulnIds: ['CVE-2027-0001'] },
      { ruleId: 'new-name', vulnIds: [] },
    ];
    expect(unacceptedRules([kev, high, newName], accepted)).toEqual([
      { ruleId: 'kev', verdict: 'block', vulnIds: ['CVE-2027-0002'] },
    ]);
  });

  it('ignore les règles qui laissent le paquet publiable (allow, warn)', () => {
    expect(unacceptedRules([high], [])).toEqual([]);
  });

  it('compte une règle sans vulnérabilité absente des règles acceptées', () => {
    expect(unacceptedRules([newName], [{ ruleId: 'kev', vulnIds: [] }])).toEqual([newName]);
  });

  it('tient tout pour nouveau si les règles acceptées sont illisibles', () => {
    expect(unacceptedRules([kev, newName], null)).toEqual([kev, newName]);
  });

  it('garde la marque d une règle présumée sur la part non acceptée', () => {
    const presumed: RuleMatch = { ...kev, verdict: 'review', presumed: true };
    const accepted = [{ ruleId: 'kev', vulnIds: ['CVE-2027-0001'] }];
    expect(unacceptedRules([presumed], accepted)).toEqual([
      { ruleId: 'kev', verdict: 'review', vulnIds: ['CVE-2027-0002'], presumed: true },
    ]);
  });

  it('compare les identifiants sans casse, comme les waivers', () => {
    expect(unacceptedRules([kev], [{ ruleId: 'kev', vulnIds: ['cve-2027-0001', 'cve-2027-0002'] }])).toEqual([]);
  });
});

describe('hasCertainMotive', () => {
  const certainKev: RuleMatch = { ruleId: 'kev', verdict: 'block', vulnIds: ['CVE-2027-0001'] };
  const presumedKev: RuleMatch = { ...certainKev, verdict: 'review', presumed: true };

  it('retient une règle du document établie par un fait certain', () => {
    expect(hasCertainMotive([presumedKev, certainKev], facts())).toBe(true);
  });

  it('écarte une règle présumée (flux KEV périmé) : elle ne suffit pas à retirer un paquet', () => {
    expect(hasCertainMotive([presumedKev], facts())).toBe(false);
  });

  it('écarte une règle intégrée dont le fait est inconnu (résumé illisible)', () => {
    const newName: RuleMatch = { ruleId: 'new-name', verdict: 'review', vulnIds: [] };
    expect(hasCertainMotive([newName], facts({ isNewName: null }))).toBe(false);
    expect(hasCertainMotive([newName], facts({ isNewName: true }))).toBe(true);
  });

  it('retient une fin de vie de distribution établie par l analyse', () => {
    const eol: RuleMatch = { ruleId: 'distro-eol', verdict: 'review', vulnIds: [] };
    expect(hasCertainMotive([eol], facts({ distroEndOfLife: true }))).toBe(true);
  });
});
