import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import type { IntegrityRuleId, PackageFacts, PolicyVerdict } from '#domain/policy.types.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { facts, PLAIN_CONTENT } from '#test/fixtures/policy.js';

// Règles intégrées « intégrité de la flotte » (SEC-02, docs/04 §3) : chaque fait, son absence, et les seules
// exemptions admises.

type Case = [rule: IntegrityRuleId, patch: Partial<PackageFacts>, verdict: PolicyVerdict];

const TRIGGERS: Case[] = [
  ['new-name', { isNewName: true }, 'review'],
  ['protected-name', { isProtectedName: true }, 'review'],
  ['name-not-owned', { nameAllowed: false }, 'block'],
  ['epoch-change', { epochChanged: true }, 'review'],
  ['shadowing', { shadows: ['openssh-server'] }, 'review'],
  ['essential', { essential: true }, 'review'],
  ['sensitive-content', { content: { ...PLAIN_CONTENT, setuid: ['/usr/bin/x'] } }, 'review'],
  ['version-jump', { exceedsUpstreamVersion: true }, 'review'],
];

const MISSING_FACTS: Case[] = [
  ['new-name', { isNewName: null }, 'review'],
  ['protected-name', { isProtectedName: null }, 'review'],
  ['name-not-owned', { nameAllowed: null }, 'block'],
  ['epoch-change', { epochChanged: null }, 'review'],
  ['shadowing', { shadows: null }, 'review'],
  ['essential', { essential: null }, 'review'],
  ['sensitive-content', { content: null }, 'review'],
  ['version-jump', { exceedsUpstreamVersion: null }, 'review'],
];

const EXEMPT_RULES: IntegrityRuleId[] = ['protected-name', 'version-jump'];
const isExempt = ([rule]: Case) => EXEMPT_RULES.includes(rule);

describe('integrityMatches', () => {
  it('ne déclenche rien sur un paquet ordinaire', () => {
    expect(integrityMatches(facts())).toEqual([]);
  });

  it.each(TRIGGERS)('%s se déclenche seule sur son fait', (ruleId, patch, verdict) => {
    expect(integrityMatches(facts(patch))).toEqual([{ ruleId, verdict, vulnIds: [] }]);
  });

  it.each(MISSING_FACTS)('%s se déclenche quand son fait manque', (ruleId, patch, verdict) => {
    expect(integrityMatches(facts(patch))).toEqual([{ ruleId, verdict, vulnIds: [] }]);
  });

  describe.each(['import', 'mirror'] as const)('origine %s', (origin) => {
    it.each([...TRIGGERS, ...MISSING_FACTS].filter(isExempt))('%s ne s applique pas (%j)', (_rule, patch) => {
      expect(integrityMatches(facts({ ...patch, origin }))).toEqual([]);
    });

    it.each([...TRIGGERS, ...MISSING_FACTS].filter((c) => !isExempt(c)))('%s s applique (%j)', (ruleId, patch) => {
      expect(integrityMatches(facts({ ...patch, origin })).map((match) => match.ruleId)).toEqual([ruleId]);
    });
  });

  it('cumule toutes les règles déclenchées', () => {
    const everything = Object.assign({}, ...TRIGGERS.map(([, patch]) => patch)) as Partial<PackageFacts>;
    expect(integrityMatches(facts(everything)).map((match) => match.ruleId)).toEqual(TRIGGERS.map(([rule]) => rule));
  });
});

describe('sensitive-content : chaque relevé de l inventaire', () => {
  it.each<[string, Partial<ContentInventory>]>([
    ['setuid', { setuid: ['/usr/bin/x'] }],
    ['setgid', { setgid: ['/usr/bin/x'] }],
    ['périphérique', { devices: ['/dev/x'] }],
    ['modifiable par tous', { worldWritable: ['/opt/x'] }],
    ['capacité', { capabilities: ['/usr/bin/x'] }],
    ['attribut étendu', { extendedAttributes: ['/usr/bin/x'] }],
    ['chemin sensible', { sensitivePaths: ['/etc/cron.d/x'] }],
    ['chemin sensible modifiable', { sensitiveWritable: ['/etc'] }],
    ['propriétaire autre que root', { nonRootOwned: ['/usr/bin/x'] }],
    ['relevé tronqué', { truncated: true }],
  ])('%s', (_case, patch) => {
    const matches = integrityMatches(facts({ content: { ...PLAIN_CONTENT, ...patch } }));
    expect(matches.map((match) => match.ruleId)).toEqual(['sensitive-content']);
  });
});
