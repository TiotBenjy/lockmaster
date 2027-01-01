import type {
  ConditionAnswer,
  PackageFacts,
  PolicyDocument,
  PolicyEvaluation,
  PolicyFinding,
  PolicyRule,
  PolicyVerdict,
  PolicyWaiver,
  RepositoryPolicy,
  RuleMatch,
} from './policy.types.js';
import { allOf, answerForFinding, answerForPackage, concernsFindings } from './policy-conditions.js';
import { integrityMatches } from './policy-integrity.js';
import { policyForRepository } from './policy-repository.js';
import { DEFAULT_RULE_ID, POLICY_VERDICTS } from './policy-values.js';
import { sameVulnerability } from './vulnerability-id.js';

// Moteur de politique (docs/04 §3) : fonction pure, sans I/O ni horloge. Le verdict est le plus sévère parmi
// les règles intégrées (SEC-02), les règles du document et `defaults.verdict`, qui sert de plancher. Une
// règle qui se déclenche ne peut donc que durcir le verdict, jamais l'adoucir.

interface RuleContext {
  readonly policy: RepositoryPolicy;
  readonly findings: readonly PolicyFinding[];
  readonly facts: PackageFacts;
  readonly activeWaivers: readonly PolicyWaiver[];
  readonly now: number;
}

function severityRank(verdict: PolicyVerdict): number {
  return POLICY_VERDICTS.indexOf(verdict);
}

/** Un fait manquant suffit à faire relire le paquet par un humain, pas à le bloquer. */
function verdictFor(rule: PolicyRule, answer: Exclude<ConditionAnswer, 'no'>): PolicyVerdict {
  const isPresumedBlock = answer === 'unknown' && rule.verdict === 'block';
  return isPresumedBlock ? 'review' : rule.verdict;
}

/**
 * 4 yeux (S7) : un waiver créé par le déposant du paquet ne lève rien pour ce paquet, sinon un maintainer
 * approuverait seul sa propre version. Un déposant ou un auteur inconnu compte comme le même compte.
 * Seul un miroir planifié n'a pas de déposant : un envoi ou un import sans déposant est un déposant inconnu.
 */
function isIndependentOfUploader(waiver: PolicyWaiver, facts: PackageFacts): boolean {
  if (facts.allowSelfApproval === true) return true;
  const isScheduledMirror = facts.origin === 'mirror' && facts.uploadedBy === null;
  if (isScheduledMirror) return true;
  const isUploaderUnknown = facts.uploadedBy === undefined || facts.uploadedBy === null;
  if (isUploaderUnknown || waiver.createdBy === undefined) return false;
  return waiver.createdBy !== facts.uploadedBy;
}

function isWaiverActive(waiver: PolicyWaiver, facts: PackageFacts, now: number): boolean {
  const coversPackage = waiver.packageName === null || waiver.packageName === facts.name;
  const coversRepository = waiver.repoId === null || waiver.repoId === facts.repoId;
  const isCurrent = waiver.revokedAt === null && now < waiver.expiresAt;
  return coversPackage && coversRepository && isCurrent && isIndependentOfUploader(waiver, facts);
}

/** Vulnérabilités que la règle doit examiner : toutes, moins celles qu'un waiver couvre. */
function findingsSubjectTo(rule: PolicyRule, context: RuleContext): readonly PolicyFinding[] {
  const isWaivable = context.policy.waivers_apply_to.some((verdict) => verdict === rule.verdict);
  if (!isWaivable) return context.findings;
  return context.findings.filter(
    ({ vulnId }) => !context.activeWaivers.some((waiver) => sameVulnerability(waiver.vulnId, vulnId)),
  );
}

/** Règle déclenchée, marquée présumée si elle ne tient qu'à des faits inconnus. */
function ruleMatch(rule: PolicyRule, answer: Exclude<ConditionAnswer, 'no'>, vulnIds: string[]): RuleMatch {
  const match = { ruleId: rule.id, verdict: verdictFor(rule, answer), vulnIds };
  if (answer === 'unknown') return { ...match, presumed: true };
  return match;
}

/** Règle de vulnérabilités : présumée si aucun constat n'est certain, et ses constats présumés listés. */
function findingRuleMatch(rule: PolicyRule, vulnIds: string[], presumedVulnIds: string[]): RuleMatch {
  const isCertain = presumedVulnIds.length < vulnIds.length;
  const match = ruleMatch(rule, isCertain ? 'yes' : 'unknown', vulnIds);
  if (presumedVulnIds.length === 0) return match;
  return { ...match, presumedVulnIds };
}

function matchRule(rule: PolicyRule, context: RuleContext): RuleMatch | undefined {
  const packageAnswer = answerForPackage(rule.when, context.facts);
  if (packageAnswer === 'no') return undefined;
  if (!concernsFindings(rule.when)) return ruleMatch(rule, packageAnswer, []);

  const vulnIds = new Set<string>();
  const certainIds = new Set<string>();
  for (const finding of findingsSubjectTo(rule, context)) {
    const answer = allOf([packageAnswer, answerForFinding(rule.when, finding, context.now)]);
    if (answer === 'no') continue;
    vulnIds.add(finding.vulnId);
    if (answer === 'yes') certainIds.add(finding.vulnId);
  }
  if (vulnIds.size === 0) return undefined;
  const sorted = [...vulnIds].sort();
  return findingRuleMatch(
    rule,
    sorted,
    sorted.filter((vulnId) => !certainIds.has(vulnId)),
  );
}

function documentMatches(context: RuleContext): RuleMatch[] {
  const matches: RuleMatch[] = [];
  for (const rule of context.policy.rules) {
    const match = matchRule(rule, context);
    if (match !== undefined) matches.push(match);
  }
  const floor = context.policy.defaults.verdict;
  if (floor !== 'allow') matches.push({ ruleId: DEFAULT_RULE_ID, verdict: floor, vulnIds: [] });
  return matches;
}

/**
 * Règles déclenchées avec leur verdict, du plus sévère au moins sévère : à égalité, règles intégrées puis ordre
 * du document. Le re-matching (docs/04 §5) en tire les couples règle-vulnérabilité qui retiendraient le paquet.
 */
export function evaluateRules(
  policy: PolicyDocument,
  findings: readonly PolicyFinding[],
  pkgFacts: PackageFacts,
  waivers: readonly PolicyWaiver[],
  now: number,
): RuleMatch[] {
  const context: RuleContext = {
    policy: policyForRepository(policy, pkgFacts.repoName),
    findings,
    facts: pkgFacts,
    activeWaivers: waivers.filter((waiver) => isWaiverActive(waiver, pkgFacts, now)),
    now,
  };
  const matches = [...integrityMatches(pkgFacts, context.policy.integrityExceptions), ...documentMatches(context)];
  // Tri stable : à égalité de verdict, l'ordre d'évaluation est gardé.
  matches.sort((left, right) => severityRank(right.verdict) - severityRank(left.verdict));
  return matches;
}

/** Verdict et règles d'une liste de règles déclenchées (evaluateRules) : la première donne son verdict. */
export function evaluationOf(matches: readonly RuleMatch[]): PolicyEvaluation {
  return {
    verdict: matches[0]?.verdict ?? 'allow',
    triggered: matches.map(({ ruleId, vulnIds }) => ({ ruleId, vulnIds })),
  };
}

/**
 * Évalue un paquet. `policy` vient de `parsePolicy` ; `now` est en millisecondes. Un malware n'arrive jamais
 * ici : il est rejeté avant la politique, sans levée possible (docs/04 §1).
 */
export function evaluate(
  policy: PolicyDocument,
  findings: readonly PolicyFinding[],
  pkgFacts: PackageFacts,
  waivers: readonly PolicyWaiver[],
  now: number,
): PolicyEvaluation {
  return evaluationOf(evaluateRules(policy, findings, pkgFacts, waivers, now));
}
