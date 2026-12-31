import type { ConditionAnswer, PackageFacts, PolicyConditions, PolicyFinding } from './policy.types.js';
import { PACKAGE_ORIGINS, SEVERITIES } from './policy-values.js';
import { nameAllowed } from './signing-key.js';
import { sameVulnerability } from './vulnerability-id.js';

// Conditions `when` d'une règle (docs/04 §3) : ET entre opérateurs, OU dans une liste. Trois réponses, car
// un fait manquant (sévérité inconnue, EPSS absent) ne vaut ni « oui » ni « non » : policy.ts en fait une
// mise en revue au plus.

const DAY_MS = 86_400_000;

type Operator = keyof PolicyConditions;
type PackageOperator = 'package_name' | 'origin' | 'has_maintainer_scripts';
type FindingOperator = Exclude<Operator, PackageOperator>;
type Expected<K extends Operator> = NonNullable<PolicyConditions[K]>;

// Le type de ces deux tables impose une implémentation à tout nouvel opérateur du schéma.
type FindingChecks = {
  readonly [K in FindingOperator]: (expected: Expected<K>, finding: PolicyFinding, now: number) => ConditionAnswer;
};
type PackageChecks = {
  readonly [K in PackageOperator]: (expected: Expected<K>, facts: PackageFacts) => ConditionAnswer;
};

function answer(isSatisfied: boolean): ConditionAnswer {
  return isSatisfied ? 'yes' : 'no';
}

/** Tout ce qui n'est pas un booléen (null, mais aussi une valeur mal convertie) est un fait manquant. */
function isExpectedFlag(expected: boolean, actual: boolean | null): ConditionAnswer {
  if (typeof actual !== 'boolean') return 'unknown';
  return answer(actual === expected);
}

/** Une valeur hors de son énumération (casse native d'un outil, faute de conversion) est un fait manquant. */
function isListedValue<T extends string>(known: readonly T[], expected: readonly T[], actual: T): ConditionAnswer {
  if (!known.includes(actual)) return 'unknown';
  return answer(expected.includes(actual));
}

function reachesThreshold(threshold: number, actual: number | null): ConditionAnswer {
  if (actual === null || !Number.isFinite(actual)) return 'unknown';
  return answer(actual >= threshold);
}

function isListedSeverity(expected: Expected<'severity'>, severity: PolicyFinding['severity']): ConditionAnswer {
  const listed = isListedValue(SEVERITIES, expected, severity);
  if (listed !== 'no') return listed;
  return severity === 'unknown' ? 'unknown' : 'no';
}

/** Une date de publication postérieure à `now` n'est pas crédible : elle compte comme absente. */
function reachesAge(days: number, publishedAt: number | null, now: number): ConditionAnswer {
  if (publishedAt === null || publishedAt > now) return 'unknown';
  return reachesThreshold(days, (now - publishedAt) / DAY_MS);
}

const FINDING_CHECKS: FindingChecks = {
  severity: (expected, finding) => isListedSeverity(expected, finding.severity),
  cvss_gte: (threshold, finding) => reachesThreshold(threshold, finding.cvss),
  epss_gte: (threshold, finding) => reachesThreshold(threshold, finding.epss),
  epss_percentile_gte: (threshold, finding) => reachesThreshold(threshold, finding.epssPercentile),
  in_kev: (expected, finding) => isExpectedFlag(expected, finding.inKev),
  fix_available: (expected, finding) => isExpectedFlag(expected, finding.fixAvailable),
  vuln_id: (expected, finding) => answer(expected.some((id) => sameVulnerability(id, finding.vulnId))),
  age_days_gte: (days, finding, now) => reachesAge(days, finding.publishedAt, now),
};

const PACKAGE_CHECKS: PackageChecks = {
  package_name: (patterns, facts) => answer(nameAllowed(facts.name, patterns)),
  origin: (expected, facts) => isListedValue(PACKAGE_ORIGINS, expected, facts.origin),
  has_maintainer_scripts: (expected, facts) => isExpectedFlag(expected, facts.hasMaintainerScripts),
};

const FINDING_OPERATORS = Object.keys(FINDING_CHECKS) as FindingOperator[];
const PACKAGE_OPERATORS = Object.keys(PACKAGE_CHECKS) as PackageOperator[];

/** Un seul « non » suffit à écarter la règle ; à défaut, un seul fait manquant rend la réponse incertaine. */
export function allOf(answers: readonly ConditionAnswer[]): ConditionAnswer {
  if (answers.includes('no')) return 'no';
  return answers.includes('unknown') ? 'unknown' : 'yes';
}

function checkFinding<K extends FindingOperator>(
  operator: K,
  when: PolicyConditions,
  finding: PolicyFinding,
  now: number,
): ConditionAnswer {
  const expected = when[operator];
  if (expected === undefined) return 'yes';
  return FINDING_CHECKS[operator](expected, finding, now);
}

function checkPackage<K extends PackageOperator>(
  operator: K,
  when: PolicyConditions,
  facts: PackageFacts,
): ConditionAnswer {
  const expected = when[operator];
  if (expected === undefined) return 'yes';
  return PACKAGE_CHECKS[operator](expected, facts);
}

/** Vrai si la règle porte sur des vulnérabilités : elle s'évalue alors une fois pour chacune. */
export function concernsFindings(when: PolicyConditions): boolean {
  return FINDING_OPERATORS.some((operator) => when[operator] !== undefined);
}

export function answerForFinding(when: PolicyConditions, finding: PolicyFinding, now: number): ConditionAnswer {
  return allOf(FINDING_OPERATORS.map((operator) => checkFinding(operator, when, finding, now)));
}

export function answerForPackage(when: PolicyConditions, facts: PackageFacts): ConditionAnswer {
  return allOf(PACKAGE_OPERATORS.map((operator) => checkPackage(operator, when, facts)));
}
