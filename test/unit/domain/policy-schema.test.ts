import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import type { PolicyDocument } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { parsePolicy } from '#domain/policy-schema.js';
import { INTEGRITY_RULE_IDS } from '#domain/policy-values.js';

// Document de politique (docs/04 §3) : schéma strict, où une faute de frappe est refusée plutôt que de
// donner une règle qui ne se déclenche jamais.

const rule = (when: unknown, id = 'essai', verdict: unknown = 'review') => ({ id, when, verdict });
const withRules = (...rules: unknown[]) => ({ ...DEFAULT_POLICY, rules });
const withOverride = (override: unknown, repo = 'debian-bookworm') => ({
  ...DEFAULT_POLICY,
  overrides: { repos: { [repo]: override } },
});

function refusal(document: unknown): LockmasterError {
  try {
    parsePolicy(document);
  } catch (error) {
    if (error instanceof LockmasterError) return error;
    throw error;
  }
  throw new Error('document accepté');
}

describe('document par défaut', () => {
  it('est accepté par le schéma et survit à un aller-retour JSON', () => {
    expect(parsePolicy(JSON.parse(JSON.stringify(DEFAULT_POLICY)))).toEqual(DEFAULT_POLICY);
  });

  it('est celui de docs/04 §3', () => {
    const expected: PolicyDocument = {
      version: 1,
      defaults: { verdict: 'allow' },
      rules: [
        { id: 'kev', when: { in_kev: true }, verdict: 'block' },
        { id: 'critical-fixable', when: { severity: ['critical'], fix_available: true }, verdict: 'block' },
        { id: 'critical', when: { severity: ['critical'] }, verdict: 'review' },
        { id: 'high-exploitable', when: { severity: ['high'], epss_percentile_gte: 0.9 }, verdict: 'review' },
        { id: 'high', when: { severity: ['high'] }, verdict: 'warn' },
      ],
      waivers_apply_to: ['warn', 'review', 'block'],
      sla: { review_hours: 72 },
      overrides: { repos: {} },
    };
    expect(DEFAULT_POLICY).toEqual(expected);
  });
});

describe('parsePolicy : opérateurs', () => {
  it.each([
    ['severity', { severity: ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'] }],
    ['cvss_gte', { cvss_gte: 10 }],
    ['epss_gte', { epss_gte: 0 }],
    ['epss_percentile_gte', { epss_percentile_gte: 1 }],
    ['in_kev', { in_kev: false }],
    ['fix_available', { fix_available: false }],
    ['vuln_id', { vuln_id: ['CVE-2026-0001', 'GHSA-aaaa-bbbb-cccc', 'ALSA-2026:0001'] }],
    ['package_name', { package_name: ['acme-*', 'libstdc++6'] }],
    ['origin', { origin: ['upload', 'import', 'mirror'] }],
    ['has_maintainer_scripts', { has_maintainer_scripts: true }],
    ['age_days_gte', { age_days_gte: 0 }],
  ])('accepte %s', (_operator, when) => {
    expect(parsePolicy(withRules(rule(when))).rules[0]?.when).toEqual(when);
  });

  it.each([
    ['opérateur inconnu', { severty: ['critical'] }],
    ['opérateur inconnu à côté d un connu', { severity: ['critical'], epss_lte: 0.1 }],
    ['aucune condition', {}],
    ['liste vide', { severity: [] }],
    ['liste de noms vide', { package_name: [] }],
    ['valeur seule au lieu d une liste', { severity: 'critical' }],
    ['sévérité inconnue du modèle', { severity: ['urgent'] }],
    ['cvss au-delà de 10', { cvss_gte: 10.1 }],
    ['cvss négatif', { cvss_gte: -1 }],
    ['cvss en texte', { cvss_gte: '9' }],
    ['epss au-delà de 1', { epss_gte: 1.01 }],
    ['percentile en pourcentage', { epss_percentile_gte: 90 }],
    ['booléen en texte', { in_kev: 'true' }],
    ['origine inconnue', { origin: ['api'] }],
    ['motif de nom avec un caractère non prévu', { package_name: ['acme?'] }],
    ['identifiant de vulnérabilité avec espace', { vuln_id: ['CVE 2026'] }],
    ['âge négatif', { age_days_gte: -1 }],
    ['âge non entier', { age_days_gte: 1.5 }],
  ])('refuse : %s', (_case, when) => {
    expect(refusal(withRules(rule(when))).code).toBe('POLICY_INVALID');
  });
});

describe('parsePolicy : structure', () => {
  it.each([
    ['null', null],
    ['tableau', []],
    ['version inconnue', { ...DEFAULT_POLICY, version: 2 }],
    ['clé racine inconnue', { ...DEFAULT_POLICY, integrity: 'off' }],
    ['clé de defaults inconnue', { ...DEFAULT_POLICY, defaults: { verdict: 'allow', force: true } }],
    ['verdict inconnu', withRules(rule({ in_kev: true }, 'essai', 'ignore'))],
    ['clé de règle inconnue', withRules({ ...rule({ in_kev: true }), enabled: false })],
    ['identifiant de règle non conforme', withRules(rule({ in_kev: true }, 'Ma Règle'))],
    ['identifiant en double', withRules(rule({ in_kev: true }), rule({ in_kev: false }))],
    ['waiver applicable à allow', { ...DEFAULT_POLICY, waivers_apply_to: ['allow'] }],
    ['délai de revue nul', { ...DEFAULT_POLICY, sla: { review_hours: 0 } }],
    ['trop de règles', withRules(...Array.from({ length: 257 }, (_, i) => rule({ in_kev: true }, `r${i}`)))],
  ])('refuse : %s', (_case, document) => {
    expect(refusal(document).code).toBe('POLICY_INVALID');
  });

  it.each(['version', 'defaults', 'rules', 'waivers_apply_to', 'sla', 'overrides'] as const)('exige %s', (key) => {
    const { [key]: _removed, ...rest } = DEFAULT_POLICY;
    expect(refusal(rest).code).toBe('POLICY_INVALID');
  });

  it("indique l'emplacement de l'erreur, sans recopier la valeur reçue", () => {
    const error = refusal(withRules(rule({ severity: ['valeur-hostile'] })));
    expect(error.message).toContain('rules.0.when.severity.0');
    expect(error.message).not.toContain('valeur-hostile');
  });
});

describe('parsePolicy : politique par dépôt', () => {
  it('accepte une règle désactivée, redéfinie ou ajoutée', () => {
    const override = {
      defaults: { verdict: 'warn' },
      disabled_rules: ['critical'],
      allow_maintainer_scripts: true,
      rules: [rule({ severity: ['high'] }, 'high', 'block'), rule({ in_kev: true }, 'ajout')],
      waivers_apply_to: ['warn'],
      sla: { review_hours: 24 },
      on_rematch: 'retire',
    };
    expect(parsePolicy(withOverride(override)).overrides.repos['debian-bookworm']).toEqual(override);
  });

  it.each([
    ['clé inconnue', { disable: ['high'] }],
    ['opérateur inconnu', { rules: [rule({ severty: ['high'] })] }],
    ['désactivation d une règle absente', { disabled_rules: ['hihg'] }],
    ['règle en double', { rules: [rule({ in_kev: true }), rule({ in_kev: true })] }],
    ['règle désactivée et redéfinie', { disabled_rules: ['high'], rules: [rule({ in_kev: true }, 'high')] }],
    ['exception de scripts non booléenne', { allow_maintainer_scripts: 'true' }],
    ['conduite de re-matching inconnue', { on_rematch: 'ignore' }],
  ])('refuse : %s', (_case, override) => {
    expect(refusal(withOverride(override)).code).toBe('POLICY_INVALID');
  });

  it.each(['../autre', 'Debian', '', 'a..b'])('refuse le nom de dépôt « %s »', (repo) => {
    expect(refusal(withOverride({}, repo)).code).toBe('POLICY_INVALID');
  });
});

describe('parsePolicy : conduite au re-matching (docs/04 §5)', () => {
  it('refuse la conduite au niveau global : elle se donne dépôt par dépôt', () => {
    expect(refusal({ ...DEFAULT_POLICY, on_rematch: 'retire' }).code).toBe('POLICY_INVALID');
  });
});

describe('parsePolicy : maintainer-scripts (SEC-02)', () => {
  it('refuse l exception de scripts au niveau global : elle se donne dépôt par dépôt', () => {
    expect(refusal({ ...DEFAULT_POLICY, allow_maintainer_scripts: true }).code).toBe('POLICY_INVALID');
  });

  it('refuse une redéfinition de maintainer-scripts, même plus sévère', () => {
    const stricter = rule({ has_maintainer_scripts: true }, 'maintainer-scripts', 'block');
    expect(refusal(withRules(stricter)).code).toBe('POLICY_INVALID');
    expect(refusal(withOverride({ rules: [stricter] })).code).toBe('POLICY_INVALID');
  });
});

describe('parsePolicy : identifiants réservés', () => {
  it.each([...INTEGRITY_RULE_IDS, 'default'])('%s ne peut être ni redéfini ni désactivé', (id) => {
    const softened = rule({ in_kev: true }, id, 'allow');
    expect(refusal(withRules(softened)).code).toBe('POLICY_INVALID');
    expect(refusal(withOverride({ rules: [softened] })).code).toBe('POLICY_INVALID');
    expect(refusal(withOverride({ disabled_rules: [id] })).code).toBe('POLICY_INVALID');
  });
});
