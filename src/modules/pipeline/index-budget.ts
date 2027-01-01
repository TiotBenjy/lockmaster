import { LockmasterError } from '#domain/errors.js';
import type { IndexBudget, IndexCostKind, IndexCosts } from '#domain/index-budget.types.js';
import { FORMAT_RULES } from './format-rules/registry.js';
import type { ChannelIndexUsage, IndexBudgetOverrun, IndexCandidate, TargetChannel } from './index-budget.types.js';

// Budgets d'un canal, contrôlés à l'entrée d'un paquet (docs/09 §M5) : à la publication il serait trop tard, un refus
// y bloquerait tout le canal, correctifs compris.

const COST_LABELS: Readonly<Record<IndexCostKind, string>> = {
  'apk-resolution': 'paires depend x provides, que chaque commande apk parcourt',
  'apk-directoryless': "paquets sans dossier, qui peuvent tronquer la base d'apk",
  'rpm-index-bytes': "octets d'index (primary et filelists), que dnf relit",
};

/** Comparé à une limite, NaN rend toujours faux et un nombre négatif fait de la place : les deux laisseraient passer. */
function assertCount(value: number | undefined, subject: string): number {
  if (value !== undefined && Number.isSafeInteger(value) && value >= 0) return value;
  throw new LockmasterError('INDEX_COST_UNKNOWN', `${subject} inconnu ou invalide`);
}

function costOf(candidate: IndexCandidate, budget: IndexBudget): number {
  return assertCount(candidate.costs[budget.kind], `coût ${budget.kind} du paquet ${candidate.packageId}`);
}

/** Lève INDEX_COST_UNKNOWN s'il manque un coût à l'un des budgets, ou s'il n'est pas un entier sûr positif ou nul. */
export function assertKnownCosts(costs: IndexCosts, budgets: readonly IndexBudget[], packageLabel: string): void {
  for (const { kind } of budgets) assertCount(costs[kind], `coût ${kind} du paquet ${packageLabel}`);
}

/** Index du dépôt qui listeraient le candidat : le sien, ou tous pour un paquet sans architecture. */
function indexesListing(candidate: IndexCandidate, { repo }: TargetChannel): readonly string[] {
  if (candidate.arch === FORMAT_RULES[repo.format].anyArch) return repo.archs;
  return repo.archs.filter((arch) => arch === candidate.arch);
}

/** Un paquet de coût nul passe toujours : il n'aggrave rien, même dans un canal déjà au-dessus d'un budget. */
export function findBudgetOverrun(
  usage: ChannelIndexUsage,
  channel: TargetChannel,
  candidate: IndexCandidate,
): IndexBudgetOverrun | null {
  const { anyArch, indexBudgets } = FORMAT_RULES[channel.repo.format];
  for (const budget of indexBudgets) {
    const cost = costOf(candidate, budget);
    if (cost === 0) continue;
    for (const arch of indexesListing(candidate, channel)) {
      const query = { channelId: channel.id, packageArchs: [arch, anyArch], budget, candidate };
      const used = assertCount(usage.usage(query), `total ${budget.kind} du canal ${channel.name} pour ${arch}`);
      if (used + cost <= budget.limit) continue;
      // Une version de plus n'ajoute pas de nom : elle passe même au-dessus de la limite, car ce peut être un correctif.
      const addsNothing = budget.counting === 'distinct-names' && usage.countsName(query);
      if (!addsNothing) return { budget, channel: channel.name, arch, used, cost };
    }
  }
  return null;
}

/** Phrase destinée à l'opérateur : ce qui déborde, de combien, et ce que le paquet attend. */
export function describeOverrun({ budget, channel, arch, used, cost }: IndexBudgetOverrun): string {
  return (
    `canal ${channel} plein pour ${arch} : ${used} + ${cost} dépasse ${budget.limit} (${COST_LABELS[budget.kind]}) ; ` +
    "le paquet reste en revue tant que d'autres paquets n'ont pas été retirés du canal"
  );
}

/** Lève CHANNEL_BUDGET_EXCEEDED si le paquet ne tient pas dans le canal. */
export function assertWithinBudgets(usage: ChannelIndexUsage, channel: TargetChannel, candidate: IndexCandidate): void {
  const overrun = findBudgetOverrun(usage, channel, candidate);
  if (overrun !== null) throw new LockmasterError('CHANNEL_BUDGET_EXCEEDED', describeOverrun(overrun));
}
