import type { ContentInventory } from './content-inventory.js';
import type { ReplayedIntegrityFacts, ReplayedRuleId } from './rematch.types.js';

// Re-matching quotidien (docs/04 §5), partie pure : faits qui rejouent les règles intégrées de l'approbation
// sans relire le paquet. Ce qui compte comme une aggravation est dans policy-couples.ts.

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
