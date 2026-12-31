import type { ContentInventory } from './content-inventory.js';
import type { IntegrityRuleId, PackageFacts, PolicyVerdict, RuleMatch } from './policy.types.js';

// Règles intégrées « intégrité de la flotte » (SEC-02, docs/04 §3). Elles ne reçoivent que les faits sur le
// paquet, ni document ni waiver : rien de configurable ne peut donc les désactiver.
//
// Un fait manquant déclenche sa règle avec son verdict habituel. C'est pourquoi chaque test compare à la
// seule valeur rassurante (`!== false`, `!== true`) au lieu de chercher la valeur alarmante.

interface IntegrityRule {
  readonly id: IntegrityRuleId;
  readonly verdict: PolicyVerdict;
  /** Import ou miroir d'un amont signé : porter un nom et une version de l'amont est leur nature. */
  readonly exemptsUpstream: boolean;
  readonly isTriggered: (facts: PackageFacts) => boolean;
}

/** Relevés dont une seule entrée suffit ; le type impose d'y ajouter tout nouveau relevé de l'inventaire. */
const CONTENT_SIGNALS: Readonly<Record<Exclude<keyof ContentInventory, 'entries' | 'truncated'>, true>> = {
  setuid: true,
  setgid: true,
  devices: true,
  worldWritable: true,
  capabilities: true,
  extendedAttributes: true,
  sensitivePaths: true,
  sensitiveWritable: true,
  nonRootOwned: true,
};
const CONTENT_SIGNAL_NAMES = Object.keys(CONTENT_SIGNALS) as (keyof typeof CONTENT_SIGNALS)[];

function isSensitive(content: ContentInventory | null): boolean {
  if (content === null || content.truncated) return true;
  return CONTENT_SIGNAL_NAMES.some((signal) => content[signal].length > 0);
}

const INTEGRITY_RULES: readonly IntegrityRule[] = [
  { id: 'new-name', verdict: 'review', exemptsUpstream: false, isTriggered: (facts) => facts.isNewName !== false },
  {
    id: 'protected-name',
    verdict: 'review',
    exemptsUpstream: true,
    isTriggered: (facts) => facts.isProtectedName !== false,
  },
  {
    id: 'name-not-owned',
    verdict: 'block',
    exemptsUpstream: false,
    isTriggered: (facts) => facts.nameAllowed !== true,
  },
  {
    id: 'epoch-change',
    verdict: 'review',
    exemptsUpstream: false,
    isTriggered: (facts) => facts.epochChanged !== false,
  },
  {
    id: 'shadowing',
    verdict: 'review',
    exemptsUpstream: false,
    isTriggered: (facts) => facts.shadows === null || facts.shadows.length > 0,
  },
  { id: 'essential', verdict: 'review', exemptsUpstream: false, isTriggered: (facts) => facts.essential !== false },
  {
    id: 'sensitive-content',
    verdict: 'review',
    exemptsUpstream: false,
    isTriggered: (facts) => isSensitive(facts.content),
  },
  {
    id: 'version-jump',
    verdict: 'review',
    exemptsUpstream: true,
    isTriggered: (facts) => facts.exceedsUpstreamVersion !== false,
  },
];

/** Règles intégrées déclenchées par le paquet, dans l'ordre de docs/04 §3. */
export function integrityMatches(facts: PackageFacts): RuleMatch[] {
  const comesFromUpstream = facts.origin === 'import' || facts.origin === 'mirror';
  const matches: RuleMatch[] = [];
  for (const rule of INTEGRITY_RULES) {
    const isExempt = rule.exemptsUpstream && comesFromUpstream;
    if (!isExempt && rule.isTriggered(facts)) matches.push({ ruleId: rule.id, verdict: rule.verdict, vulnIds: [] });
  }
  return matches;
}
