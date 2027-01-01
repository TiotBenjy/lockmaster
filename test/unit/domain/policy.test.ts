import { describe, expect, it } from 'vitest';
import { evaluate, evaluateRules } from '#domain/policy.js';
import type {
  PackageFacts,
  PolicyConditions,
  PolicyDocument,
  PolicyFinding,
  PolicyVerdict,
  PolicyWaiver,
} from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';
import { parsePolicy } from '#domain/policy-schema.js';
import { DAY_MS, facts, finding, NOW, policyWith, waiver } from '#test/fixtures/policy.js';

// Moteur de politique (docs/04 §3, docs/10 « Politique ») : tables de cas. Les règles intégrées ont les
// leurs dans policy-integrity.test.ts.

const CVE = 'CVE-2026-0001';

/** Verdict d'une règle unique `block` : `block` = condition vérifiée, `review` = fait manquant. */
function verdictOf(when: PolicyConditions, found: PolicyFinding[], pkg: PackageFacts = facts()): PolicyVerdict {
  return evaluate(policyWith([{ id: 'essai', when, verdict: 'block' }]), found, pkg, [], NOW).verdict;
}

describe('opérateurs sur la vulnérabilité', () => {
  it.each<[string, PolicyConditions, Partial<PolicyFinding>, PolicyVerdict]>([
    ['sévérité citée', { severity: ['high', 'critical'] }, { severity: 'critical' }, 'block'],
    ['sévérité non citée', { severity: ['high', 'critical'] }, { severity: 'medium' }, 'allow'],
    ['sévérité inconnue', { severity: ['critical'] }, { severity: 'unknown' }, 'review'],
    ['sévérité inconnue citée', { severity: ['unknown'] }, { severity: 'unknown' }, 'block'],
    ['sévérité connue, règle sur inconnue', { severity: ['unknown'] }, { severity: 'low' }, 'allow'],
    ['CVSS égal au seuil', { cvss_gte: 7 }, { cvss: 7 }, 'block'],
    ['CVSS sous le seuil', { cvss_gte: 7 }, { cvss: 6.9 }, 'allow'],
    ['CVSS absent', { cvss_gte: 7 }, { cvss: null }, 'review'],
    ['CVSS non numérique', { cvss_gte: 7 }, { cvss: Number.NaN }, 'review'],
    ['EPSS égal au seuil', { epss_gte: 0.5 }, { epss: 0.5 }, 'block'],
    ['EPSS sous le seuil', { epss_gte: 0.5 }, { epss: 0.499 }, 'allow'],
    ['EPSS absent', { epss_gte: 0.5 }, { epss: null }, 'review'],
    ['centile EPSS égal au seuil', { epss_percentile_gte: 0.9 }, { epssPercentile: 0.9 }, 'block'],
    ['centile EPSS sous le seuil', { epss_percentile_gte: 0.9 }, { epssPercentile: 0.899 }, 'allow'],
    ['centile EPSS absent', { epss_percentile_gte: 0.9 }, { epssPercentile: null }, 'review'],
    ['dans KEV', { in_kev: true }, { inKev: true }, 'block'],
    ['hors de KEV', { in_kev: true }, { inKev: false }, 'allow'],
    ['KEV non chargé', { in_kev: true }, { inKev: null }, 'review'],
    ['règle hors de KEV', { in_kev: false }, { inKev: false }, 'block'],
    ['règle hors de KEV, dans KEV', { in_kev: false }, { inKev: true }, 'allow'],
    ['correctif disponible', { fix_available: true }, { fixAvailable: true }, 'block'],
    ['aucun correctif', { fix_available: true }, { fixAvailable: false }, 'allow'],
    ['correctif inconnu', { fix_available: true }, { fixAvailable: null }, 'review'],
    ['règle sans correctif', { fix_available: false }, { fixAvailable: false }, 'block'],
    ['identifiant cité', { vuln_id: ['CVE-2026-0002', CVE] }, {}, 'block'],
    ['identifiant cité, autre casse', { vuln_id: ['cve-2026-0001'] }, {}, 'block'],
    ['identifiant non cité', { vuln_id: ['CVE-2026-00011'] }, {}, 'allow'],
    ['âge égal au seuil', { age_days_gte: 30 }, { publishedAt: NOW - 30 * DAY_MS }, 'block'],
    ['âge sous le seuil', { age_days_gte: 30 }, { publishedAt: NOW - 30 * DAY_MS + 1 }, 'allow'],
    ['âge nul', { age_days_gte: 0 }, { publishedAt: NOW }, 'block'],
    ['date absente', { age_days_gte: 30 }, { publishedAt: null }, 'review'],
    ['date dans le futur', { age_days_gte: 30 }, { publishedAt: NOW + 1 }, 'review'],
  ])('%s : %j avec %j -> %s', (_case, when, patch, expected) => {
    expect(verdictOf(when, [finding(patch)])).toBe(expected);
  });

  it.each<PolicyConditions>([{ severity: ['low'] }, { in_kev: false }, { age_days_gte: 0 }])(
    'une condition sur la vulnérabilité ne se vérifie pas sans vulnérabilité (%j)',
    (when) => {
      expect(verdictOf(when, [])).toBe('allow');
    },
  );
});

describe('opérateurs sur le paquet', () => {
  it.each<[string, PolicyConditions, Partial<PackageFacts>, PolicyVerdict]>([
    ['motif de nom', { package_name: ['autre', 'acme-*'] }, {}, 'block'],
    ['nom exact', { package_name: ['acme-agent'] }, {}, 'block'],
    ['motif ancré', { package_name: ['agent', 'acme'] }, {}, 'allow'],
    ['nom sensible à la casse', { package_name: ['ACME-*'] }, {}, 'allow'],
    ['origine citée', { origin: ['import', 'upload'] }, {}, 'block'],
    ['origine non citée', { origin: ['import'] }, { origin: 'mirror' }, 'allow'],
    ['scripts présents', { has_maintainer_scripts: true }, { hasMaintainerScripts: true }, 'block'],
    ['scripts absents', { has_maintainer_scripts: true }, { hasMaintainerScripts: false }, 'allow'],
    ['scripts inconnus', { has_maintainer_scripts: true }, { hasMaintainerScripts: null }, 'review'],
    ['règle sans script', { has_maintainer_scripts: false }, { hasMaintainerScripts: false }, 'block'],
  ])('%s : %j avec %j -> %s', (_case, when, patch, expected) => {
    expect(verdictOf(when, [], facts(patch))).toBe(expected);
  });

  it('une règle qui ne porte que sur le paquet ne cite aucune vulnérabilité', () => {
    const policy = policyWith([{ id: 'nom', when: { package_name: ['acme-*'] }, verdict: 'warn' }]);
    expect(evaluate(policy, [finding()], facts(), [], NOW)).toEqual({
      verdict: 'warn',
      triggered: [{ ruleId: 'nom', vulnIds: [] }],
    });
  });
});

describe('combinaison des conditions', () => {
  const when: PolicyConditions = { severity: ['critical'], fix_available: true, origin: ['upload'] };
  const critical = finding({ severity: 'critical', fixAvailable: true });

  it.each<[string, PolicyFinding[], Partial<PackageFacts>, PolicyVerdict]>([
    ['toutes vérifiées', [critical], {}, 'block'],
    ['une fausse sur la vulnérabilité', [{ ...critical, fixAvailable: false }], {}, 'allow'],
    ['une fausse sur le paquet', [critical], { origin: 'import' }, 'allow'],
    ['une inconnue', [{ ...critical, fixAvailable: null }], {}, 'review'],
    ['une inconnue et une fausse', [{ ...critical, severity: 'low', fixAvailable: null }], {}, 'allow'],
    [
      'réparties sur deux vulnérabilités',
      [finding({ severity: 'critical' }), finding({ vulnId: 'CVE-2', fixAvailable: true })],
      {},
      'allow',
    ],
    [
      'une certaine et une inconnue',
      [critical, finding({ vulnId: 'CVE-2', severity: 'unknown', fixAvailable: true })],
      {},
      'block',
    ],
  ])('%s', (_case, found, patch, expected) => {
    expect(verdictOf(when, found, facts(patch))).toBe(expected);
  });

  it('un fait de paquet manquant plafonne aussi une règle sur les vulnérabilités', () => {
    const mixed: PolicyConditions = { severity: ['critical'], has_maintainer_scripts: true };
    expect(verdictOf(mixed, [critical], facts({ hasMaintainerScripts: null }))).toBe('review');
  });

  it.each<PolicyVerdict>(['allow', 'warn', 'review'])('un fait manquant ne durcit pas le verdict %s', (verdict) => {
    const policy = policyWith([{ id: 'essai', when: { in_kev: true }, verdict }]);
    expect(evaluate(policy, [finding({ inKev: null })], facts(), [], NOW).verdict).toBe(verdict);
  });
});

describe('politique par défaut', () => {
  it.each<[string, Partial<PolicyFinding>, PolicyVerdict, string[]]>([
    ['KEV', { inKev: true }, 'block', ['kev']],
    ['critique corrigeable', { severity: 'critical', fixAvailable: true }, 'block', ['critical-fixable', 'critical']],
    ['critique sans correctif', { severity: 'critical' }, 'review', ['critical']],
    [
      'critique, correctif inconnu',
      { severity: 'critical', fixAvailable: null },
      'review',
      ['critical-fixable', 'critical'],
    ],
    ['élevée exploitable', { severity: 'high', epssPercentile: 0.9 }, 'review', ['high-exploitable', 'high']],
    ['élevée peu exploitable', { severity: 'high', epssPercentile: 0.89 }, 'warn', ['high']],
    ['élevée, EPSS absent', { severity: 'high', epssPercentile: null }, 'review', ['high-exploitable', 'high']],
    ['moyenne', { severity: 'medium', epssPercentile: 1, fixAvailable: true }, 'allow', []],
    ['faible', { severity: 'low' }, 'allow', []],
    ['négligeable', { severity: 'negligible' }, 'allow', []],
    ['inconnue', { severity: 'unknown' }, 'review', ['critical', 'high']],
    ['faible, KEV non chargé', { inKev: null }, 'review', ['kev']],
  ])('%s -> %s', (_case, patch, verdict, rules) => {
    const result = evaluate(DEFAULT_POLICY, [finding(patch)], facts(), [], NOW);
    expect(result).toEqual({ verdict, triggered: rules.map((ruleId) => ({ ruleId, vulnIds: [CVE] })) });
  });

  it.each<[string, Partial<PackageFacts>, PolicyVerdict]>([
    ['upload avec script', { hasMaintainerScripts: true }, 'review'],
    ['upload sans script', {}, 'allow'],
    ['upload, scripts non inventoriés', { hasMaintainerScripts: null }, 'review'],
    ['import avec script', { hasMaintainerScripts: true, origin: 'import' }, 'allow'],
    ['miroir avec script', { hasMaintainerScripts: true, origin: 'mirror' }, 'allow'],
  ])('%s -> %s', (_case, patch, verdict) => {
    expect(evaluate(DEFAULT_POLICY, [], facts(patch), [], NOW).verdict).toBe(verdict);
  });
});

describe('faits hors type (fail closed)', () => {
  it.each<[string, PolicyConditions, PolicyFinding[], Partial<PackageFacts>]>([
    ['sévérité hors énumération', { severity: ['critical'] }, [finding({ severity: 'Critical' as 'critical' })], {}],
    ['KEV non booléen', { in_kev: true }, [finding({ inKev: undefined as unknown as boolean })], {}],
    ['correctif non booléen', { fix_available: true }, [finding({ fixAvailable: 'yes' as unknown as boolean })], {}],
    [
      'scripts non booléen',
      { has_maintainer_scripts: true },
      [],
      { hasMaintainerScripts: undefined as unknown as boolean },
    ],
    ['origine hors énumération', { origin: ['upload'] }, [], { origin: 'amont' as 'upload' }],
  ])('%s : review au lieu de allow', (_case, when, found, patch) => {
    expect(verdictOf(when, found, facts(patch))).toBe('review');
  });
});

describe('verdict et règles déclenchées', () => {
  it('la plus sévère l emporte, quel que soit l ordre du document', () => {
    const rules: PolicyDocument['rules'] = [
      { id: 'autorise', when: { severity: ['low'] }, verdict: 'allow' },
      { id: 'avertit', when: { severity: ['low'] }, verdict: 'warn' },
      { id: 'bloque', when: { severity: ['low'] }, verdict: 'block' },
      { id: 'revoit', when: { severity: ['low'] }, verdict: 'review' },
    ];
    const order = ['bloque', 'revoit', 'avertit', 'autorise'];
    for (const document of [policyWith(rules), policyWith(rules.toReversed())]) {
      const result = evaluate(document, [finding()], facts(), [], NOW);
      expect(result.verdict).toBe('block');
      expect(result.triggered.map(({ ruleId }) => ruleId)).toEqual(order);
    }
  });

  it('à sévérité égale, les règles intégrées puis l ordre du document', () => {
    const found = [finding({ severity: 'critical' })];
    const pkg = facts({ isNewName: true, essential: true, hasMaintainerScripts: true });
    expect(evaluate(DEFAULT_POLICY, found, pkg, [], NOW).triggered.map(({ ruleId }) => ruleId)).toEqual([
      'new-name',
      'essential',
      'maintainer-scripts',
      'critical',
    ]);
  });

  it('les vulnérabilités citées sont triées et sans doublon', () => {
    const found = ['CVE-2026-0003', CVE, 'CVE-2026-0003'].map((vulnId) => finding({ vulnId, inKev: true }));
    expect(evaluate(DEFAULT_POLICY, found, facts(), [], NOW).triggered).toEqual([
      { ruleId: 'kev', vulnIds: [CVE, 'CVE-2026-0003'] },
    ]);
  });

  it.each<[PolicyVerdict, PolicyVerdict, string[]]>([
    ['allow', 'warn', ['regle']],
    ['warn', 'warn', ['regle', 'default']],
    ['review', 'review', ['default', 'regle']],
    ['block', 'block', ['default', 'regle']],
  ])('defaults.verdict = %s est un plancher face à une règle warn -> %s', (floor, verdict, rules) => {
    const policy = policyWith([{ id: 'regle', when: { severity: ['low'] }, verdict: 'warn' }], {
      defaults: { verdict: floor },
    });
    const result = evaluate(policy, [finding()], facts(), [], NOW);
    expect(result.verdict).toBe(verdict);
    expect(result.triggered.map(({ ruleId }) => ruleId)).toEqual(rules);
  });
});

describe('waivers', () => {
  const kev = finding({ inKev: true });
  const verdictWith = (...waivers: PolicyWaiver[]) => evaluate(DEFAULT_POLICY, [kev], facts(), waivers, NOW).verdict;

  it.each<[string, Partial<PolicyWaiver>, PolicyVerdict]>([
    ['actif, global', {}, 'allow'],
    ['autre casse de l identifiant', { vulnId: 'cve-2026-0001' }, 'allow'],
    ['paquet et dépôt visés', { packageName: 'acme-agent', repoId: 'repo-1' }, 'allow'],
    ['autre CVE', { vulnId: 'CVE-2026-0002' }, 'block'],
    ['autre paquet', { packageName: 'acme-agent2' }, 'block'],
    ['nom de paquet pris au pied de la lettre', { packageName: 'acme-*' }, 'block'],
    ['autre dépôt', { repoId: 'repo-2' }, 'block'],
    ['bon paquet, autre dépôt', { packageName: 'acme-agent', repoId: 'repo-2' }, 'block'],
    ['une milliseconde avant l expiration', { expiresAt: NOW + 1 }, 'allow'],
    ['à l instant de l expiration', { expiresAt: NOW }, 'block'],
    ['expiré', { expiresAt: NOW - 1 }, 'block'],
    ['révoqué', { revokedAt: NOW - 1 }, 'block'],
    ['révocation datée du futur', { revokedAt: NOW + 1 }, 'block'],
  ])('%s -> %s', (_case, patch, expected) => {
    expect(verdictWith(waiver(patch))).toBe(expected);
  });

  describe('4 yeux : waiver créé par le déposant', () => {
    const byUploader = waiver({ createdBy: 'account-uploader' });
    const verdictFor = (pkg: Partial<PackageFacts>, ...waivers: PolicyWaiver[]) =>
      evaluate(DEFAULT_POLICY, [kev], facts(pkg), waivers, NOW).verdict;

    it('ne neutralise rien', () => {
      expect(verdictWith(byUploader)).toBe('block');
    });

    it('neutralise si l auto-approbation est autorisée par le réglage', () => {
      expect(verdictFor({ allowSelfApproval: true }, byUploader)).toBe('allow');
    });

    it('vaut quand aucun compte n a déposé le paquet (miroir planifié)', () => {
      expect(verdictFor({ origin: 'mirror', uploadedBy: null }, byUploader)).toBe('allow');
    });

    it.each(['upload', 'import'] as const)('un paquet %s sans déposant n accepte aucun waiver', (origin) => {
      expect(verdictFor({ origin, uploadedBy: null }, waiver())).toBe('block');
    });

    it('ne neutralise rien si le déposant ou l auteur du waiver est inconnu', () => {
      const { uploadedBy: _unknown, ...withoutUploader } = facts();
      expect(evaluate(DEFAULT_POLICY, [kev], withoutUploader, [waiver()], NOW).verdict).toBe('block');
      const { createdBy: _author, ...anonymous } = waiver();
      expect(verdictWith(anonymous)).toBe('block');
    });

    it('n empêche pas le waiver d un autre compte de valoir', () => {
      expect(verdictWith(byUploader, waiver())).toBe('allow');
    });
  });

  it('un waiver expiré n annule pas un waiver actif', () => {
    expect(verdictWith(waiver({ expiresAt: NOW - 1 }), waiver())).toBe('allow');
  });

  it('ne neutralise la règle que pour son CVE', () => {
    const found = [kev, finding({ vulnId: 'CVE-2026-0002', inKev: true })];
    expect(evaluate(DEFAULT_POLICY, found, facts(), [waiver()], NOW)).toEqual({
      verdict: 'block',
      triggered: [{ ruleId: 'kev', vulnIds: ['CVE-2026-0002'] }],
    });
  });

  it('ne s applique qu aux règles des verdicts de waivers_apply_to', () => {
    const found = [finding({ severity: 'critical', fixAvailable: true })];
    const policy: PolicyDocument = { ...DEFAULT_POLICY, waivers_apply_to: ['warn', 'review'] };
    expect(evaluate(policy, found, facts(), [waiver()], NOW).triggered).toEqual([
      { ruleId: 'critical-fixable', vulnIds: [CVE] },
    ]);
  });

  it('juge le verdict écrit dans la règle, pas le verdict plafonné faute de fait', () => {
    const policy: PolicyDocument = { ...DEFAULT_POLICY, waivers_apply_to: ['review'] };
    const result = evaluate(policy, [finding({ inKev: null })], facts(), [waiver()], NOW);
    expect(result).toEqual({ verdict: 'review', triggered: [{ ruleId: 'kev', vulnIds: [CVE] }] });
  });

  it('ne lève ni une règle qui ne porte que sur le paquet, ni une règle intégrée, ni le plancher', () => {
    const pkg = facts({ hasMaintainerScripts: true, isNewName: true });
    const policy: PolicyDocument = { ...DEFAULT_POLICY, defaults: { verdict: 'warn' } };
    expect(evaluate(policy, [kev], pkg, [waiver()], NOW).triggered.map(({ ruleId }) => ruleId)).toEqual([
      'new-name',
      'maintainer-scripts',
      'default',
    ]);
  });
});

describe('distribution en fin de vie', () => {
  it('met en revue même sans vulnérabilité, sans adoucir un blocage', () => {
    expect(evaluate(DEFAULT_POLICY, [], facts({ distroEndOfLife: true }), [], NOW).verdict).toBe('review');
    const blocked = evaluate(DEFAULT_POLICY, [finding({ inKev: true })], facts({ distroEndOfLife: true }), [], NOW);
    expect(blocked.verdict).toBe('block');
    expect(blocked.triggered.map(({ ruleId }) => ruleId)).toEqual(['kev', 'distro-eol']);
  });
});

describe('politique par dépôt', () => {
  const withOverrides = (repos: PolicyDocument['overrides']['repos']) =>
    parsePolicy({ ...DEFAULT_POLICY, overrides: { repos } });
  const scripted = facts({ hasMaintainerScripts: true });
  const high = finding({ severity: 'high' });

  it('désactive une règle dans ce dépôt seulement', () => {
    const policy = withOverrides({ 'debian-bookworm': { disabled_rules: ['high'] } });
    expect(evaluate(policy, [high], facts(), [], NOW).verdict).toBe('allow');
    expect(evaluate(policy, [high], facts({ repoName: 'rocky-9' }), [], NOW).verdict).toBe('warn');
  });

  it('écarte maintainer-scripts dans le seul dépôt qui l accorde explicitement (SEC-18)', () => {
    const policy = withOverrides({ 'debian-bookworm': { allow_maintainer_scripts: true } });
    expect(evaluate(policy, [], scripted, [], NOW).verdict).toBe('allow');
    expect(evaluate(policy, [], { ...scripted, repoName: 'rocky-9' }, [], NOW).verdict).toBe('review');
  });

  it('maintainer-scripts s applique même à un document qui ne la cite pas (SEC-02)', () => {
    expect(evaluate(policyWith([]), [], scripted, [], NOW)).toEqual({
      verdict: 'review',
      triggered: [{ ruleId: 'maintainer-scripts', vulnIds: [] }],
    });
  });

  it('redéfinit une règle à sa place et ajoute les nouvelles à la fin', () => {
    const policy = withOverrides({
      'debian-bookworm': {
        rules: [
          { id: 'ajout', when: { severity: ['high'] }, verdict: 'block' },
          { id: 'high', when: { severity: ['high'] }, verdict: 'block' },
        ],
      },
    });
    expect(evaluate(policy, [high], facts(), [], NOW)).toEqual({
      verdict: 'block',
      triggered: [
        { ruleId: 'high', vulnIds: [CVE] },
        { ruleId: 'ajout', vulnIds: [CVE] },
      ],
    });
  });

  it('remplace le verdict par défaut et la portée des waivers', () => {
    const policy = withOverrides({ 'debian-bookworm': { defaults: { verdict: 'review' }, waivers_apply_to: [] } });
    expect(evaluate(policy, [high], facts(), [waiver()], NOW).triggered).toEqual([
      { ruleId: 'default', vulnIds: [] },
      { ruleId: 'high', vulnIds: [CVE] },
    ]);
  });

  it('un dépôt nommé comme une propriété héritée garde la politique globale', () => {
    expect(evaluate(DEFAULT_POLICY, [high], facts({ repoName: 'constructor' }), [], NOW).verdict).toBe('warn');
  });
});

describe('evaluateRules', () => {
  it('rend les règles déclenchées avec leur verdict, dans l ordre et au verdict de evaluate', () => {
    const policy = policyWith([
      { id: 'kev', when: { in_kev: true }, verdict: 'block' },
      { id: 'low', when: { severity: ['low'] }, verdict: 'warn' },
    ]);
    const findings = [finding({ inKev: true })];
    const subject = facts({ isNewName: true });
    const matches = evaluateRules(policy, findings, subject, [], NOW);
    expect(matches.map(({ ruleId, verdict }) => `${ruleId}:${verdict}`)).toEqual([
      'kev:block',
      'new-name:review',
      'low:warn',
    ]);
    const evaluation = evaluate(policy, findings, subject, [], NOW);
    expect(evaluation.triggered).toEqual(matches.map(({ ruleId, vulnIds }) => ({ ruleId, vulnIds })));
    expect(evaluation.verdict).toBe(matches[0]?.verdict);
  });
});

describe('evaluateRules : règle présumée', () => {
  const kev = policyWith([{ id: 'kev', when: { in_kev: true }, verdict: 'block' }]);

  it('marque présumée une règle qui ne tient qu à un fait inconnu (catalogue KEV périmé)', () => {
    const [match] = evaluateRules(kev, [finding({ inKev: null })], facts(), [], NOW);
    expect(match).toEqual({
      ruleId: 'kev',
      verdict: 'review',
      vulnIds: ['CVE-2026-0001'],
      presumed: true,
      presumedVulnIds: ['CVE-2026-0001'],
    });
  });

  it('règle certaine grâce à un constat : les constats à fait inconnu restent présumés, un par un', () => {
    const findings = [finding({ inKev: null }), finding({ vulnId: 'CVE-2026-0002', inKev: true })];
    const [match] = evaluateRules(kev, findings, facts(), [], NOW);
    expect(match).toEqual({
      ruleId: 'kev',
      verdict: 'block',
      vulnIds: ['CVE-2026-0001', 'CVE-2026-0002'],
      presumedVulnIds: ['CVE-2026-0001'],
    });
  });

  it('ne marque rien quand tous les constats sont certains', () => {
    const [match] = evaluateRules(kev, [finding({ inKev: true })], facts(), [], NOW);
    expect(match).toEqual({ ruleId: 'kev', verdict: 'block', vulnIds: ['CVE-2026-0001'] });
  });
});
