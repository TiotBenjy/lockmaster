import { describe, expect, it } from 'vitest';
import type { RuleMatch } from '#domain/policy.types.js';
import { hasRetireMotive, policyCouples, unacceptedCouples } from '#domain/policy-couples.js';
import type { PolicyCouple } from '#domain/policy-couples.types.js';
import { facts } from '#test/fixtures/policy.js';

// Couples règle-vulnérabilité d'une évaluation (docs/04 §5) : ce que le re-matching compare à l'évaluation
// acceptée à l'approbation et à la précédente, avec le verdict et la certitude de chaque couple.

const couple = (patch: Partial<PolicyCouple> = {}): PolicyCouple => ({
  ruleId: 'kev',
  vulnId: 'CVE-2027-0001',
  verdict: 'block',
  certain: true,
  ...patch,
});

describe('policyCouples', () => {
  it('rend un couple par vulnérabilité, avec le verdict de la règle et sa certitude', () => {
    const kev: RuleMatch = {
      ruleId: 'kev',
      verdict: 'block',
      vulnIds: ['CVE-2027-0001', 'CVE-2027-0002'],
      presumedVulnIds: ['CVE-2027-0002'],
    };
    expect(policyCouples([kev], facts())).toEqual([
      couple(),
      couple({ vulnId: 'CVE-2027-0002', verdict: 'review', certain: false }),
    ]);
  });

  it('rend une règle de paquet comme un couple sans vulnérabilité', () => {
    const rule: RuleMatch = { ruleId: 'internal-only', verdict: 'review', vulnIds: [], presumed: true };
    expect(policyCouples([rule], facts())).toEqual([
      { ruleId: 'internal-only', vulnId: null, verdict: 'review', certain: false },
    ]);
  });

  it('tient une règle intégrée pour certaine si son fait est connu', () => {
    const newName: RuleMatch = { ruleId: 'new-name', verdict: 'review', vulnIds: [] };
    expect(policyCouples([newName], facts({ isNewName: true }))[0]?.certain).toBe(true);
    expect(policyCouples([newName], facts({ isNewName: null }))[0]?.certain).toBe(false);
  });

  it('ne garde que les couples qui retiendraient le paquet (review, block)', () => {
    const warn: RuleMatch = { ruleId: 'high', verdict: 'warn', vulnIds: ['CVE-2027-0003'] };
    expect(policyCouples([warn], facts())).toEqual([]);
  });
});

describe('unacceptedCouples', () => {
  it('accepte un couple enregistré au même verdict et à la même certitude', () => {
    expect(unacceptedCouples([couple()], [couple()])).toEqual([]);
  });

  it('compare les identifiants sans casse, comme les waivers', () => {
    expect(unacceptedCouples([couple()], [couple({ vulnId: 'cve-2027-0001' })])).toEqual([]);
  });

  it('KEV périmé à l approbation puis confirmé : review présumé accepté, block certain non accepté', () => {
    const accepted = [couple({ verdict: 'review', certain: false })];
    expect(unacceptedCouples([couple()], accepted)).toEqual([couple()]);
  });

  it('confirmation au même verdict : un couple présumé devenu certain n est pas accepté', () => {
    const accepted = [couple({ verdict: 'review', certain: false })];
    const current = couple({ verdict: 'review', certain: true });
    expect(unacceptedCouples([current], accepted)).toEqual([current]);
  });

  it('règle durcie sous le même identifiant (review -> block) : le couple n est plus accepté', () => {
    expect(unacceptedCouples([couple()], [couple({ verdict: 'review' })])).toEqual([couple()]);
  });

  it('un couple devenu présumé ou moins sévère reste accepté', () => {
    expect(unacceptedCouples([couple({ verdict: 'review', certain: false })], [couple()])).toEqual([]);
  });

  it('une règle de paquet se compare sans vulnérabilité', () => {
    const rule = couple({ ruleId: 'new-name', vulnId: null, verdict: 'review' });
    expect(unacceptedCouples([rule], [rule])).toEqual([]);
    expect(unacceptedCouples([rule], [couple()])).toEqual([rule]);
  });

  it('tient tout pour nouveau si les couples acceptés sont inconnus (fail closed)', () => {
    expect(unacceptedCouples([couple()], null)).toEqual([couple()]);
  });
});

describe('hasRetireMotive', () => {
  it('retient un couple certain', () => {
    expect(hasRetireMotive([couple({ certain: false }), couple()])).toBe(true);
  });

  it('écarte un couple présumé : un flux périmé ne suffit pas à retirer', () => {
    expect(hasRetireMotive([couple({ certain: false })])).toBe(false);
  });

  it('écarte la fin de vie de la distribution : un seul bit de la base Grype retirerait tout le dépôt', () => {
    expect(hasRetireMotive([couple({ ruleId: 'distro-eol', vulnId: null, verdict: 'review' })])).toBe(false);
  });
});
