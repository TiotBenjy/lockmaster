import type { IntegrityRuleId, PackageFacts, PolicyVerdict, RuleMatch } from './policy.types.js';
import type { CoupleVerdict, PolicyCouple } from './policy-couples.types.js';
import { INTEGRITY_RULE_IDS, POLICY_VERDICTS } from './policy-values.js';

// Couples règle-vulnérabilité d'une évaluation de la politique (docs/04 §5). Le re-matching compare ceux de la
// nouvelle évaluation à ceux de l'évaluation acceptée à l'approbation (aggravation) et à ceux de la précédente
// (déjà notifiée). Un couple n'est couvert que par le même couple, enregistré à un verdict au moins aussi
// sévère, et qui n'était pas présumé s'il est désormais certain : une CVE que le flux KEV confirme après une
// approbation sur un flux périmé est une aggravation.

/** Couple d'une règle déclenchée, à n'importe quel verdict. */
type RawCouple = Omit<PolicyCouple, 'verdict'> & { verdict: PolicyVerdict };

/** Fait dont dépend chaque règle intégrée : connu, la règle est établie ; inconnu (null), elle est présumée. */
const INTEGRITY_FACT_KNOWN: Readonly<Record<IntegrityRuleId, (facts: PackageFacts) => boolean>> = {
  'maintainer-scripts': (facts) => facts.hasMaintainerScripts !== null,
  'new-name': (facts) => facts.isNewName !== null,
  'protected-name': (facts) => facts.isProtectedName !== null,
  'name-not-owned': (facts) => facts.nameAllowed !== null,
  'epoch-change': (facts) => facts.epochChanged !== null,
  shadowing: (facts) => facts.shadows !== null,
  essential: (facts) => facts.essential !== null,
  'sensitive-content': (facts) => facts.content !== null,
  'version-jump': (facts) => facts.exceedsUpstreamVersion !== null,
  'distro-eol': (facts) => facts.distroEndOfLife !== null,
};

/**
 * Règle intégrée qui ne suffit jamais à retirer un paquet : la fin de vie de la distribution est un seul bit
 * de la base Grype, commun à tout un dépôt, qui le viderait en un passage.
 */
const NEVER_RETIRES: ReadonlySet<string> = new Set<IntegrityRuleId>(['distro-eol']);

function rank(verdict: PolicyVerdict): number {
  return POLICY_VERDICTS.indexOf(verdict);
}

function isIntegrityRule(ruleId: string): ruleId is IntegrityRuleId {
  return (INTEGRITY_RULE_IDS as readonly string[]).includes(ruleId);
}

/** Verdict d'un couple présumé : un fait manquant fait relire, il ne bloque pas (verdictFor de policy.ts). */
function presumedVerdict(verdict: PolicyVerdict): PolicyVerdict {
  if (verdict === 'block') return 'review';
  return verdict;
}

function isCoupleVerdict(verdict: PolicyVerdict): verdict is CoupleVerdict {
  return verdict === 'review' || verdict === 'block';
}

function couplesOfMatch(match: RuleMatch, facts: PackageFacts): RawCouple[] {
  const { ruleId, verdict } = match;
  if (isIntegrityRule(ruleId)) return [{ ruleId, vulnId: null, verdict, certain: INTEGRITY_FACT_KNOWN[ruleId](facts) }];
  if (match.vulnIds.length === 0) return [{ ruleId, vulnId: null, verdict, certain: match.presumed !== true }];
  const presumed = new Set(match.presumedVulnIds ?? []);
  return match.vulnIds.map((vulnId) => {
    if (presumed.has(vulnId)) return { ruleId, vulnId, verdict: presumedVerdict(verdict), certain: false };
    return { ruleId, vulnId, verdict, certain: true };
  });
}

/** Couples de niveau revue ou blocage d'une évaluation (evaluateRules), avec leur certitude. */
export function policyCouples(matches: readonly RuleMatch[], facts: PackageFacts): PolicyCouple[] {
  const couples: PolicyCouple[] = [];
  for (const couple of matches.flatMap((match) => couplesOfMatch(match, facts))) {
    const { verdict } = couple;
    if (isCoupleVerdict(verdict)) couples.push({ ...couple, verdict });
  }
  return couples;
}

/** Clé d'un couple : règle et vulnérabilité, dont la casse varie selon les sources (sameVulnerability). */
function coupleKey(couple: Pick<PolicyCouple, 'ruleId' | 'vulnId'>): string {
  return JSON.stringify([couple.ruleId, couple.vulnId?.toUpperCase() ?? null]);
}

function covers(recorded: PolicyCouple, current: PolicyCouple): boolean {
  if (rank(recorded.verdict) < rank(current.verdict)) return false;
  const isConfirmed = !recorded.certain && current.certain;
  return !isConfirmed;
}

/**
 * Couples de `current` que `recorded` ne couvre pas. `recorded` : couples de l'évaluation acceptée à
 * l'approbation, ou de la précédente ; null s'ils sont inconnus, et tout est alors nouveau (fail closed).
 */
export function unacceptedCouples(
  current: readonly PolicyCouple[],
  recorded: readonly PolicyCouple[] | null,
): PolicyCouple[] {
  if (recorded === null) return [...current];
  const byKey = new Map(recorded.map((couple) => [coupleKey(couple), couple]));
  return current.filter((couple) => {
    const previous = byKey.get(coupleKey(couple));
    return previous === undefined || !covers(previous, couple);
  });
}

/**
 * Vrai si l'un des couples suffit à retirer un paquet sans humain (option `retire`) : établi par des faits
 * connus, et hors fin de vie de la distribution. Un flux KEV périmé, qu'un attaquant réseau provoque en
 * bloquant l'accès sortant, rend présumés les couples de la règle `kev` : ils sont notifiés, jamais retirés.
 */
export function hasRetireMotive(couples: readonly PolicyCouple[]): boolean {
  return couples.some((couple) => couple.certain && !NEVER_RETIRES.has(couple.ruleId));
}
