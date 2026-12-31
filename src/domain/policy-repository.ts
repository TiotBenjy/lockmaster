import type { PolicyDocument, PolicyRule, RepositoryPolicy } from './policy.types.js';

// Politique d'un dépôt : ses particularités (`overrides.repos.<nom>`) fusionnées sur la politique globale
// (docs/04 §3). Une règle de même identifiant est remplacée à sa place, une nouvelle s'ajoute à la fin.

function mergeRules(
  globalRules: readonly PolicyRule[],
  repoRules: readonly PolicyRule[],
  disabledIds: readonly string[],
): PolicyRule[] {
  const merged = new Map(globalRules.map((rule) => [rule.id, rule]));
  for (const rule of repoRules) merged.set(rule.id, rule);
  for (const id of disabledIds) merged.delete(id);
  return [...merged.values()];
}

export function policyForRepository(policy: PolicyDocument, repoName: string): RepositoryPolicy {
  const { repos } = policy.overrides;
  // `constructor` est un nom de dépôt valide : ne pas lire une propriété héritée.
  const override = Object.hasOwn(repos, repoName) ? repos[repoName] : undefined;
  if (override === undefined) {
    const { defaults, rules, waivers_apply_to, sla } = policy;
    return { defaults, rules, waivers_apply_to, sla, integrityExceptions: { allowMaintainerScripts: false } };
  }
  return {
    defaults: override.defaults ?? policy.defaults,
    rules: mergeRules(policy.rules, override.rules ?? [], override.disabled_rules ?? []),
    waivers_apply_to: override.waivers_apply_to ?? policy.waivers_apply_to,
    sla: override.sla ?? policy.sla,
    // Seule la valeur `true` écrite pour ce dépôt accorde l'exception.
    integrityExceptions: { allowMaintainerScripts: override.allow_maintainer_scripts === true },
  };
}
