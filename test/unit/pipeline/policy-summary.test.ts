import { describe, expect, it } from 'vitest';
import { policySummary, reviewRules } from '#pipeline/policy-summary.js';

// Résumé du scan_run `policy` : tout ce que l'évaluation peut écrire doit se relire, sinon la revue et le
// re-matching le prendraient pour un résumé illisible.

describe('policySummary puis reviewRules', () => {
  it('relit un identifiant de vulnérabilité de 128 caractères, la longueur admise à l analyse', () => {
    const vulnId = `GHSA-${'x'.repeat(123)}`;
    const summary = policySummary({ verdict: 'block', triggered: [{ ruleId: 'kev', vulnIds: [vulnId] }] });
    expect(reviewRules(JSON.stringify(summary))).toEqual([{ ruleId: 'kev', vulnIds: [vulnId], vulnCount: 1 }]);
  });

  it('relit autant de règles que la politique peut en déclencher (256 règles du document et intégrées)', () => {
    const triggered = Array.from({ length: 270 }, (_, index) => ({ ruleId: `rule-${String(index)}`, vulnIds: [] }));
    const summary = policySummary({ verdict: 'review', triggered });
    expect(reviewRules(JSON.stringify(summary))).toHaveLength(270);
  });
});
