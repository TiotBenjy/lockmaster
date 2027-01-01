import type { ContentInventory } from './content-inventory.js';
import type { PolicyVerdict, RuleMatch, TriggeredRule } from './policy.types.js';
import { POLICY_VERDICTS } from './policy-values.js';
import type { ReplayedIntegrityFacts, ReplayedRuleId } from './rematch.types.js';
import { sameVulnerability } from './vulnerability-id.js';

// Re-matching quotidien (docs/04 §5), partie pure : ce qui compte comme une aggravation à signaler, et les
// faits qui rejouent les règles intégrées de l'admission sans relire le paquet.

/** Verdicts qui retirent un paquet de la publication s'ils sont rendus à l'admission. */
const UNPUBLISHABLE: ReadonlySet<PolicyVerdict> = new Set(['review', 'block']);

function rank(verdict: PolicyVerdict): number {
  return POLICY_VERDICTS.indexOf(verdict);
}

/**
 * Vrai si `next` retiendrait le paquet (revue ou blocage) et qu'il est plus sévère que `previous`, dernier
 * verdict de politique enregistré (null : aucun). `allow -> warn` n'en est pas une : le paquet resterait
 * publiable. Un paquet approuvé par un humain après une revue part de `review` : seul `block` l'aggrave.
 */
export function isBlockingEscalation(previous: PolicyVerdict | null, next: PolicyVerdict): boolean {
  if (!UNPUBLISHABLE.has(next)) return false;
  if (previous === null) return true;
  return rank(next) > rank(previous);
}

const EMPTY_CONTENT: ContentInventory = {
  entries: 0,
  setuid: [],
  setgid: [],
  devices: [],
  worldWritable: [],
  capabilities: [],
  extendedAttributes: [],
  sensitivePaths: [],
  sensitiveWritable: [],
  nonRootOwned: [],
  truncated: false,
};

/** Résumé d'admission illisible : chaque fait est inconnu, donc chaque règle se déclenche (fail closed). */
const UNKNOWN_FACTS: ReplayedIntegrityFacts = {
  isNewName: null,
  isProtectedName: null,
  nameAllowed: null,
  epochChanged: null,
  shadows: null,
  essential: null,
  content: null,
  exceedsUpstreamVersion: null,
};

/**
 * Faits qui redéclenchent exactement les règles intégrées relevées à l'admission (`triggered` du dernier
 * scan_run `policy`), et aucune autre. Une règle déclenchée est rejouée par un fait inconnu quand la valeur
 * d'origine n'a pas été gardée (noms visés, inventaire) : le moteur la déclenche de même.
 */
export function replayedIntegrityFacts(triggeredRuleIds: readonly string[] | null): ReplayedIntegrityFacts {
  if (triggeredRuleIds === null) return UNKNOWN_FACTS;
  const was = (ruleId: ReplayedRuleId) => triggeredRuleIds.includes(ruleId);
  return {
    isNewName: was('new-name'),
    isProtectedName: was('protected-name'),
    nameAllowed: !was('name-not-owned'),
    epochChanged: was('epoch-change'),
    shadows: was('shadowing') ? null : [],
    essential: was('essential'),
    content: was('sensitive-content') ? null : EMPTY_CONTENT,
    exceedsUpstreamVersion: was('version-jump'),
  };
}

/** Vrai si la règle figurait parmi les règles acceptées, pour cette vulnérabilité (null : règle de paquet). */
function isAccepted(ruleId: string, vulnId: string | null, accepted: readonly TriggeredRule[] | null): boolean {
  const rule = accepted?.find((candidate) => candidate.ruleId === ruleId);
  if (rule === undefined) return false;
  if (vulnId === null) return true;
  return rule.vulnIds.some((acceptedId) => sameVulnerability(acceptedId, vulnId));
}

/** Part nouvelle d'une règle déclenchée : ses vulnérabilités non acceptées, ou la règle de paquet entière. */
function unacceptedPart(match: RuleMatch, accepted: readonly TriggeredRule[] | null): TriggeredRule | undefined {
  if (match.vulnIds.length === 0) {
    if (isAccepted(match.ruleId, null, accepted)) return undefined;
    return { ruleId: match.ruleId, vulnIds: [] };
  }
  const vulnIds = match.vulnIds.filter((vulnId) => !isAccepted(match.ruleId, vulnId, accepted));
  if (vulnIds.length === 0) return undefined;
  return { ruleId: match.ruleId, vulnIds };
}

/**
 * Couples règle-vulnérabilité qui retiendraient le paquet (verdict `review` ou `block`) et qui ne figuraient pas
 * parmi les règles `accepted` (celles de l'évaluation acceptée à l'approbation, ou de la précédente). Un paquet
 * approuvé en `review` pour ses scripts mainteneur est ainsi aggravé par une nouvelle CVE critique, au même
 * verdict. `accepted` illisible (null) : tout est nouveau (fail closed).
 */
export function unacceptedRules(
  matches: readonly RuleMatch[],
  accepted: readonly TriggeredRule[] | null,
): TriggeredRule[] {
  const unaccepted: TriggeredRule[] = [];
  for (const match of matches) {
    if (!UNPUBLISHABLE.has(match.verdict)) continue;
    const part = unacceptedPart(match, accepted);
    if (part !== undefined) unaccepted.push(part);
  }
  return unaccepted;
}
