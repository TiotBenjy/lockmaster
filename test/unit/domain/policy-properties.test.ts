import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import { evaluate } from '#domain/policy.js';
import type {
  PackageFacts,
  PolicyConditions,
  PolicyDocument,
  PolicyFinding,
  PolicyRule,
  PolicyVerdict,
  PolicyWaiver,
} from '#domain/policy.types.js';
import { integrityMatches } from '#domain/policy-integrity.js';
import { parsePolicy } from '#domain/policy-schema.js';
import { PACKAGE_ORIGINS, POLICY_VERDICTS, SEVERITIES } from '#domain/policy-values.js';
import { DAY_MS, NOW, PLAIN_CONTENT } from '#test/fixtures/policy.js';

// Propriétés du moteur de politique (docs/04 §3, SEC-02), sur des documents, des faits, des vulnérabilités et
// des waivers quelconques. Peu de valeurs distinctes par champ, pour que les règles se déclenchent souvent.

const RUNS = { numRuns: 1000 };
const VULN_IDS = ['CVE-1', 'CVE-2', 'CVE-3'];
const REPO_NAME = 'debian-bookworm';

const nullable = <T>(value: fc.Arbitrary<T>) => fc.option(value, { nil: null });
const verdict = fc.constantFrom(...POLICY_VERDICTS);
const ratio = fc.constantFrom(0, 0.5, 0.9, 1);
const someOf = <T>(values: readonly T[]) => fc.subarray([...values], { minLength: 1 });

const findingArbitrary: fc.Arbitrary<PolicyFinding> = fc.record({
  vulnId: fc.constantFrom(...VULN_IDS),
  severity: fc.constantFrom(...SEVERITIES),
  cvss: nullable(fc.constantFrom(0, 5, 10)),
  epss: nullable(ratio),
  epssPercentile: nullable(ratio),
  inKev: nullable(fc.boolean()),
  fixAvailable: nullable(fc.boolean()),
  publishedAt: nullable(fc.constantFrom(NOW - 40 * DAY_MS, NOW, NOW + DAY_MS)),
});

const contentArbitrary: fc.Arbitrary<ContentInventory> = fc.constantFrom(
  PLAIN_CONTENT,
  { ...PLAIN_CONTENT, setuid: ['/usr/bin/x'] },
  { ...PLAIN_CONTENT, truncated: true },
);

const factsArbitrary: fc.Arbitrary<PackageFacts> = fc.record({
  repoId: fc.constant('repo-1'),
  repoName: fc.constant(REPO_NAME),
  name: fc.constantFrom('acme-agent', 'openssl'),
  origin: fc.constantFrom(...PACKAGE_ORIGINS),
  hasMaintainerScripts: nullable(fc.boolean()),
  isNewName: nullable(fc.boolean()),
  isProtectedName: nullable(fc.boolean()),
  nameAllowed: nullable(fc.boolean()),
  epochChanged: nullable(fc.boolean()),
  shadows: nullable(fc.constantFrom<string[]>([], ['openssl'])),
  essential: nullable(fc.boolean()),
  content: nullable(contentArbitrary),
  exceedsUpstreamVersion: nullable(fc.boolean()),
  distroEndOfLife: nullable(fc.boolean()),
  uploadedBy: nullable(fc.constantFrom('account-1', 'account-2')),
  allowSelfApproval: fc.boolean(),
});

const waiverArbitrary: fc.Arbitrary<PolicyWaiver> = fc.record({
  vulnId: fc.constantFrom(...VULN_IDS),
  packageName: nullable(fc.constantFrom('acme-agent', 'openssl')),
  repoId: nullable(fc.constantFrom('repo-1', 'repo-2')),
  createdBy: fc.constantFrom('account-1', 'account-2', 'account-3'),
  expiresAt: fc.constantFrom(NOW - 1, NOW, NOW + 1),
  revokedAt: nullable(fc.constant(NOW - 1)),
});

const conditionsArbitrary = fc
  .record(
    {
      severity: someOf(SEVERITIES),
      cvss_gte: fc.constantFrom(0, 5, 10),
      epss_gte: ratio,
      epss_percentile_gte: ratio,
      in_kev: fc.boolean(),
      fix_available: fc.boolean(),
      vuln_id: someOf(VULN_IDS),
      age_days_gte: fc.constantFrom(0, 30, 60),
      package_name: someOf(['acme-*', 'openssl']),
      origin: someOf(PACKAGE_ORIGINS),
      has_maintainer_scripts: fc.boolean(),
    },
    { requiredKeys: [] },
  )
  .filter((when) => Object.keys(when).length > 0) as fc.Arbitrary<PolicyConditions>;

const rulesArbitrary = (ids: string[]): fc.Arbitrary<PolicyRule[]> =>
  fc.uniqueArray(fc.record({ id: fc.constantFrom(...ids), when: conditionsArbitrary, verdict }), {
    selector: ({ id }) => id,
    maxLength: ids.length,
  });
const waiversApplyTo = fc.subarray<'warn' | 'review' | 'block'>(['warn', 'review', 'block']);

/** Documents acceptés par le schéma, politique de dépôt comprise. */
const policyArbitrary: fc.Arbitrary<PolicyDocument> = fc
  .record({
    defaults: fc.record({ verdict }),
    rules: rulesArbitrary(['a', 'b', 'c', 'd']),
    waivers_apply_to: waiversApplyTo,
    overrideRules: rulesArbitrary(['c', 'd', 'e']),
    overrideDefaults: fc.record({ verdict }),
    disableFirst: fc.boolean(),
  })
  .map(({ defaults, rules, waivers_apply_to, overrideRules, overrideDefaults, disableFirst }) => {
    const redefined = new Set(overrideRules.map(({ id }) => id));
    const candidates = rules.map(({ id }) => id).filter((id) => !redefined.has(id));
    const disabled_rules = disableFirst ? candidates.slice(0, 1) : [];
    return parsePolicy({
      version: 1,
      defaults,
      rules,
      waivers_apply_to,
      sla: { review_hours: 72 },
      overrides: { repos: { [REPO_NAME]: { defaults: overrideDefaults, rules: overrideRules, disabled_rules } } },
    });
  });

const findingsArbitrary = fc.array(findingArbitrary, { maxLength: 4 });
const waiversArbitrary = fc.array(waiverArbitrary, { maxLength: 4 });
const rank = (value: PolicyVerdict) => POLICY_VERDICTS.indexOf(value);

describe('evaluate (propriétés)', () => {
  it("ajouter une vulnérabilité n'adoucit jamais le verdict", () => {
    fc.assert(
      fc.property(
        policyArbitrary,
        findingsArbitrary,
        findingArbitrary,
        factsArbitrary,
        waiversArbitrary,
        (policy, found, added, pkg, waivers) => {
          const before = evaluate(policy, found, pkg, waivers, NOW).verdict;
          const after = evaluate(policy, [...found, added], pkg, waivers, NOW).verdict;
          expect(rank(after)).toBeGreaterThanOrEqual(rank(before));
        },
      ),
      RUNS,
    );
  });

  it('SEC-02 : aucun document ni waiver ne neutralise une règle intégrée', () => {
    fc.assert(
      fc.property(
        policyArbitrary,
        findingsArbitrary,
        factsArbitrary,
        waiversArbitrary,
        (policy, found, pkg, waivers) => {
          const result = evaluate(policy, found, pkg, waivers, NOW);
          const triggeredIds = result.triggered.map(({ ruleId }) => ruleId);
          for (const match of integrityMatches(pkg, { allowMaintainerScripts: false })) {
            expect(triggeredIds).toContain(match.ruleId);
            expect(rank(result.verdict)).toBeGreaterThanOrEqual(rank(match.verdict));
          }
        },
      ),
      RUNS,
    );
  });

  it("un waiver n'aggrave jamais le verdict, et un waiver expiré ou révoqué ne change rien", () => {
    fc.assert(
      fc.property(
        policyArbitrary,
        findingsArbitrary,
        factsArbitrary,
        waiversArbitrary,
        waiverArbitrary,
        (policy, found, pkg, waivers, added) => {
          const before = evaluate(policy, found, pkg, waivers, NOW);
          const after = evaluate(policy, found, pkg, [...waivers, added], NOW);
          expect(rank(after.verdict)).toBeLessThanOrEqual(rank(before.verdict));
          const isInactive = added.expiresAt <= NOW || added.revokedAt !== null;
          if (isInactive) expect(after).toEqual(before);
        },
      ),
      RUNS,
    );
  });

  it('4 yeux : un waiver créé par le déposant ne change rien, sauf auto-approbation autorisée', () => {
    fc.assert(
      fc.property(
        policyArbitrary,
        findingsArbitrary,
        factsArbitrary,
        waiversArbitrary,
        waiverArbitrary,
        (policy, found, anyPkg, waivers, anyWaiver) => {
          const pkg = { ...anyPkg, uploadedBy: 'account-1', allowSelfApproval: false };
          // Waiver actif et couvrant le paquet : seul son auteur, le déposant, l'écarte.
          const added = { ...anyWaiver, createdBy: 'account-1', packageName: null, repoId: null, expiresAt: NOW + 1 };
          const selfWaiver = { ...added, revokedAt: null };
          const before = evaluate(policy, found, pkg, waivers, NOW);
          expect(evaluate(policy, found, pkg, [...waivers, selfWaiver], NOW)).toEqual(before);
        },
      ),
      RUNS,
    );
  });

  it("perdre un fait n'autorise jamais un paquet que ce fait faisait revoir ou bloquer", () => {
    const losable = ['cvss', 'epss', 'epssPercentile', 'inKev', 'fixAvailable', 'publishedAt'] as const;
    fc.assert(
      fc.property(
        policyArbitrary,
        findingArbitrary,
        factsArbitrary,
        fc.constantFrom(...losable),
        (policy, found, pkg, lost) => {
          const known = evaluate(policy, [found], pkg, [], NOW).verdict;
          const degraded = evaluate(policy, [{ ...found, [lost]: null }], pkg, [], NOW).verdict;
          const expectedFloor = Math.min(rank(known), rank('review'));
          expect(rank(degraded)).toBeGreaterThanOrEqual(expectedFloor);
        },
      ),
      RUNS,
    );
  });

  it("ne dépend pas de l'ordre des vulnérabilités ni des waivers, et ne modifie pas ses arguments", () => {
    fc.assert(
      fc.property(
        policyArbitrary,
        findingsArbitrary,
        factsArbitrary,
        waiversArbitrary,
        (policy, found, pkg, waivers) => {
          const inputs = JSON.stringify([policy, found, pkg, waivers]);
          const direct = evaluate(policy, found, pkg, waivers, NOW);
          expect(evaluate(policy, found.toReversed(), pkg, waivers.toReversed(), NOW)).toEqual(direct);
          expect(JSON.stringify([policy, found, pkg, waivers])).toBe(inputs);
        },
      ),
      RUNS,
    );
  });
});
