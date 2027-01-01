import type { IntegrityRuleId, PackageFacts } from './policy.types.js';

// Types du re-matching quotidien (docs/04 §5). Le code est dans rematch.ts.

/**
 * Règles intégrées rejouées au re-matching telles qu'évaluées à l'admission : elles portent sur le contenu du
 * paquet et sur le parc au moment de la revue, qui ne sont pas relus. `maintainer-scripts` (fait relu en base)
 * et `distro-eol` (nouvelle analyse CVE) sont recalculées.
 */
export type ReplayedRuleId = Exclude<IntegrityRuleId, 'maintainer-scripts' | 'distro-eol'>;

/** Faits de la politique qui reproduisent les règles intégrées de l'admission. */
export type ReplayedIntegrityFacts = Pick<
  PackageFacts,
  | 'isNewName'
  | 'isProtectedName'
  | 'nameAllowed'
  | 'epochChanged'
  | 'shadows'
  | 'essential'
  | 'content'
  | 'exceedsUpstreamVersion'
>;
