import { describe, expect, it } from 'vitest';
import type { PolicyDocument } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { rematchActionForRepository } from '#domain/policy-repository.js';

// Conduite d'un dépôt quand le re-matching CVE aggrave le verdict d'un paquet publié (docs/04 §5) :
// `notify` par défaut, `retire` seulement si la politique l'écrit pour ce dépôt.

const withOverride = (repos: PolicyDocument['overrides']['repos']): PolicyDocument => ({
  ...DEFAULT_POLICY,
  overrides: { repos },
});

describe('rematchActionForRepository', () => {
  it('rend notify sans particularité de dépôt', () => {
    expect(rematchActionForRepository(DEFAULT_POLICY, 'interne')).toBe('notify');
  });

  it('rend notify pour un dépôt dont la particularité ne dit rien du re-matching', () => {
    expect(rematchActionForRepository(withOverride({ interne: { sla: { review_hours: 24 } } }), 'interne')).toBe(
      'notify',
    );
  });

  it('rend retire pour le seul dépôt qui le demande', () => {
    const policy = withOverride({ interne: { on_rematch: 'retire' }, autre: { on_rematch: 'notify' } });
    expect(rematchActionForRepository(policy, 'interne')).toBe('retire');
    expect(rematchActionForRepository(policy, 'autre')).toBe('notify');
    expect(rematchActionForRepository(policy, 'tiers')).toBe('notify');
  });

  it('ne lit pas une propriété héritée', () => {
    expect(rematchActionForRepository(DEFAULT_POLICY, 'constructor')).toBe('notify');
  });
});
