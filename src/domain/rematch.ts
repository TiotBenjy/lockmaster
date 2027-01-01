import type { ContentInventory } from './content-inventory.js';
import type { IntegrityRuleId, PackageFacts, PolicyVerdict, RuleMatch, TriggeredRule } from './policy.types.js';
import { INTEGRITY_RULE_IDS } from './policy-values.js';
import type { ReplayedIntegrityFacts, ReplayedRuleId } from './rematch.types.js';
import { sameVulnerability } from './vulnerability-id.js';

// Re-matching quotidien (docs/04 §5), partie pure : ce qui compte comme une aggravation à signaler, et les
// faits qui rejouent les règles intégrées de l'approbation sans relire le paquet.

/** Verdicts qui retirent un paquet de la publication s'ils sont rendus à l'admission. */
const UNPUBLISHABLE: ReadonlySet<PolicyVerdict> = new Set(['review', 'block']);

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
  epochChanged: null,
  shadows: null,
  essential: null,
  content: null,
  exceedsUpstreamVersion: null,
};

/**
 * Faits qui redéclenchent exactement les règles intégrées relevées à l'approbation (`triggered` du scan_run
 * `policy` accepté), et aucune autre. Une règle déclenchée est rejouée par un fait inconnu quand la valeur
 * d'origine n'a pas été gardée (noms visés, inventaire) : le moteur la déclenche de même.
 */
export function replayedIntegrityFacts(triggeredRuleIds: readonly string[] | null): ReplayedIntegrityFacts {
  if (triggeredRuleIds === null) return UNKNOWN_FACTS;
  const was = (ruleId: ReplayedRuleId) => triggeredRuleIds.includes(ruleId);
  return {
    isNewName: was('new-name'),
    isProtectedName: was('protected-name'),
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
function unacceptedPart(match: RuleMatch, accepted: readonly TriggeredRule[] | null): RuleMatch | undefined {
  if (match.vulnIds.length === 0) {
    if (isAccepted(match.ruleId, null, accepted)) return undefined;
    return match;
  }
  const vulnIds = match.vulnIds.filter((vulnId) => !isAccepted(match.ruleId, vulnId, accepted));
  if (vulnIds.length === 0) return undefined;
  return { ...match, vulnIds };
}

/**
 * Couples règle-vulnérabilité qui retiendraient le paquet (verdict `review` ou `block`) et qui ne figuraient pas
 * parmi les règles `accepted` (celles de l'évaluation acceptée à l'approbation, ou de la précédente). Un paquet
 * approuvé en `review` pour ses scripts mainteneur est ainsi aggravé par une nouvelle CVE critique, au même
 * verdict. `accepted` illisible (null) : tout est nouveau (fail closed).
 */
export function unacceptedRules(matches: readonly RuleMatch[], accepted: readonly TriggeredRule[] | null): RuleMatch[] {
  const unaccepted: RuleMatch[] = [];
  for (const match of matches) {
    if (!UNPUBLISHABLE.has(match.verdict)) continue;
    const part = unacceptedPart(match, accepted);
    if (part !== undefined) unaccepted.push(part);
  }
  return unaccepted;
}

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

function isIntegrityRule(ruleId: string): ruleId is IntegrityRuleId {
  return (INTEGRITY_RULE_IDS as readonly string[]).includes(ruleId);
}

function isCertain(motive: RuleMatch, facts: PackageFacts): boolean {
  if (motive.presumed === true) return false;
  if (!isIntegrityRule(motive.ruleId)) return true;
  return INTEGRITY_FACT_KNOWN[motive.ruleId](facts);
}

/**
 * Vrai si l'un des motifs d'une aggravation est établi par un fait connu. Un retrait automatique (option
 * `retire`) l'exige : un flux KEV périmé, qu'un attaquant réseau peut provoquer en bloquant l'accès sortant,
 * rend la règle `kev` présumée pour tout paquet qui a un constat, et retirerait sinon tout le catalogue. Une
 * aggravation présumée est notifiée.
 */
export function hasCertainMotive(motives: readonly RuleMatch[], facts: PackageFacts): boolean {
  return motives.some((motive) => isCertain(motive, facts));
}
