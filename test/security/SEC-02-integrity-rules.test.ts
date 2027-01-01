import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { declaresEssential } from '#domain/control-fields.js';
import { LockmasterError } from '#domain/errors.js';
import { evaluate } from '#domain/policy.js';
import type { PackageFacts, PolicyDocument, PolicyRule, PolicyVerdict, PolicyWaiver } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { parsePolicy } from '#domain/policy-schema.js';
import { INTEGRITY_RULE_IDS, PACKAGE_ORIGINS, POLICY_VERDICTS, SEVERITIES } from '#domain/policy-values.js';
import { facts, finding, NOW, PLAIN_CONTENT } from '#test/fixtures/policy.js';

// SEC-02 : les règles « intégrité de la flotte » (nom nouveau, protégé ou non possédé, epoch, masquage,
// Essential, contenu sensible, saut de version, scripts mainteneur sur un upload) sont intégrées au moteur.
// Aucun document de politique, aucune politique de dépôt, aucun waiver ne les désactive ni n'adoucit leur
// verdict ; leurs identifiants sont réservés. Seule exception : `allow_maintainer_scripts`, accordée
// explicitement à un dépôt donné (4 yeux à la charge du service, SEC-18), et à lui seul.

const RUNS = { numRuns: 1000 };
const REPO = 'debian-bookworm';
const NO_EXCEPTION = { allowMaintainerScripts: false };
const rank = (verdict: PolicyVerdict) => POLICY_VERDICTS.indexOf(verdict);
const nullable = <T>(value: fc.Arbitrary<T>) => fc.option(value, { nil: null });
const verdict = fc.constantFrom(...POLICY_VERDICTS);

const factsArbitrary: fc.Arbitrary<PackageFacts> = fc.record({
  repoId: fc.constant('repo-1'),
  repoName: fc.constantFrom(REPO, 'rocky-9'),
  name: fc.constantFrom('acme-agent', 'openssl'),
  origin: fc.constantFrom(...PACKAGE_ORIGINS),
  hasMaintainerScripts: nullable(fc.boolean()),
  isNewName: nullable(fc.boolean()),
  isProtectedName: nullable(fc.boolean()),
  nameAllowed: nullable(fc.boolean()),
  epochChanged: nullable(fc.boolean()),
  shadows: nullable(fc.constantFrom<string[]>([], ['openssl'])),
  essential: nullable(fc.boolean()),
  content: nullable(fc.constantFrom(PLAIN_CONTENT, { ...PLAIN_CONTENT, setuid: ['/usr/bin/x'] })),
  exceedsUpstreamVersion: nullable(fc.boolean()),
});

const ruleArbitrary = (id: string): fc.Arbitrary<PolicyRule> =>
  fc.record({
    id: fc.constant(id),
    when: fc.oneof(
      fc.record({ severity: fc.subarray([...SEVERITIES], { minLength: 1 }) }),
      fc.record({ origin: fc.subarray([...PACKAGE_ORIGINS], { minLength: 1 }) }),
      fc.record({ has_maintainer_scripts: fc.boolean() }),
      fc.record({ package_name: fc.constantFrom<string[]>(['*'], ['acme-*']) }),
    ),
    verdict,
  });

/** Documents acceptés par le schéma, avec la politique de dépôt la plus permissive possible. */
const policyArbitrary: fc.Arbitrary<PolicyDocument> = fc
  .record({
    defaults: verdict,
    rules: fc.tuple(ruleArbitrary('a'), ruleArbitrary('b')),
    repoDefaults: verdict,
    repoRule: ruleArbitrary('c'),
    disableFirst: fc.boolean(),
  })
  .map(({ defaults, rules, repoDefaults, repoRule, disableFirst }) =>
    parsePolicy({
      version: 1,
      defaults: { verdict: defaults },
      rules,
      waivers_apply_to: ['warn', 'review', 'block'],
      sla: { review_hours: 72 },
      overrides: {
        repos: {
          [REPO]: {
            defaults: { verdict: repoDefaults },
            rules: [repoRule],
            disabled_rules: disableFirst ? ['a'] : [],
            waivers_apply_to: ['warn', 'review', 'block'],
          },
        },
      },
    }),
  );

const waiversArbitrary: fc.Arbitrary<PolicyWaiver[]> = fc.array(
  fc.record({
    vulnId: fc.constant('CVE-2026-0001'),
    packageName: fc.constant(null),
    repoId: fc.constant(null),
    expiresAt: fc.constant(NOW + 1),
    revokedAt: fc.constant(null),
  }),
  { maxLength: 2 },
);

function refused(document: unknown): boolean {
  try {
    parsePolicy(document);
    return false;
  } catch (error) {
    return error instanceof LockmasterError && error.code === 'POLICY_INVALID';
  }
}

describe('SEC-02 : règles d intégrité de la flotte non désactivables', () => {
  it('aucun document, aucune politique de dépôt ni aucun waiver ne neutralise une règle intégrée', () => {
    fc.assert(
      fc.property(policyArbitrary, factsArbitrary, waiversArbitrary, (policy, pkg, waivers) => {
        const result = evaluate(policy, [finding({ severity: 'critical' })], pkg, waivers, NOW);
        const triggeredIds = result.triggered.map(({ ruleId }) => ruleId);
        for (const match of integrityMatches(pkg, NO_EXCEPTION)) {
          expect(triggeredIds).toContain(match.ruleId);
          expect(rank(result.verdict)).toBeGreaterThanOrEqual(rank(match.verdict));
        }
      }),
      RUNS,
    );
  });

  it('un upload qui a (ou peut avoir) des scripts mainteneur va au moins en revue, quel que soit le document', () => {
    const scripts = fc.constantFrom<boolean | null>(true, null);
    fc.assert(
      fc.property(policyArbitrary, factsArbitrary, scripts, (policy, pkg, hasMaintainerScripts) => {
        const upload = { ...pkg, origin: 'upload' as const, hasMaintainerScripts };
        expect(rank(evaluate(policy, [], upload, [], NOW).verdict)).toBeGreaterThanOrEqual(rank('review'));
      }),
      RUNS,
    );
  });

  it('Essential et Protected sont lus sans casse, comme dpkg, et mènent au moins en revue', () => {
    const variants = [{ Essential: 'yes' }, { ESSENTIAL: 'yes' }, { essential: 'Yes' }, { protected: 'yes' }];
    for (const control of variants) {
      expect(declaresEssential(control)).toBe(true);
      const pkg = facts({ essential: declaresEssential(control) });
      expect(rank(evaluate(DEFAULT_POLICY, [], pkg, [], NOW).verdict)).toBeGreaterThanOrEqual(rank('review'));
    }
    expect(declaresEssential({ Essential: 'no', Protected: 'no' })).toBe(false);
  });

  it('un paquet d une distribution en fin de vie (ou inconnue) va au moins en revue, quelle que soit l origine', () => {
    const endOfLife = fc.constantFrom<boolean | null>(true, null);
    fc.assert(
      fc.property(policyArbitrary, factsArbitrary, waiversArbitrary, endOfLife, (policy, pkg, waivers, eol) => {
        const result = evaluate(
          policy,
          [finding({ severity: 'critical' })],
          { ...pkg, distroEndOfLife: eol },
          waivers,
          NOW,
        );
        expect(rank(result.verdict)).toBeGreaterThanOrEqual(rank('review'));
        expect(result.triggered.map(({ ruleId }) => ruleId)).toContain('distro-eol');
      }),
      RUNS,
    );
  });

  it.each([...INTEGRITY_RULE_IDS])('l identifiant %s est réservé : ni redéfini, ni désactivé', (id) => {
    const softened = { id, when: { severity: ['low'] }, verdict: 'allow' };
    const override = (content: unknown) => ({ ...DEFAULT_POLICY, overrides: { repos: { [REPO]: content } } });
    expect(refused({ ...DEFAULT_POLICY, rules: [softened] })).toBe(true);
    expect(refused(override({ rules: [softened] }))).toBe(true);
    expect(refused(override({ disabled_rules: [id] }))).toBe(true);
  });

  it('l exception de scripts ne vaut que pour le dépôt qui l accorde, et ne se donne pas globalement', () => {
    const policy = parsePolicy({
      ...DEFAULT_POLICY,
      overrides: { repos: { [REPO]: { allow_maintainer_scripts: true } } },
    });
    const scripted = facts({ hasMaintainerScripts: true });
    expect(evaluate(policy, [], scripted, [], NOW).verdict).toBe('allow');
    expect(evaluate(policy, [], { ...scripted, repoName: 'rocky-9' }, [], NOW).verdict).toBe('review');
    expect(refused({ ...DEFAULT_POLICY, allow_maintainer_scripts: true })).toBe(true);
  });
});
