import { first, qb, run } from '../query.js';
import type { Tx } from '../tx.js';

// Retraits automatiques du re-matching (table rematch_retirement, docs/04 §5) : le plafond les compte sur une
// fenêtre glissante lue en base, pour qu'aucun nombre de passages ne le remette à zéro.

export function recordRematchRetirement(t: Tx, packageId: string, retiredAt: number): void {
  run(t, qb.insertInto('rematch_retirement').values({ package_id: packageId, retired_at: retiredAt }));
}

/** Retraits datés d'après `since` (index rematch_retirement_at). */
export function countRematchRetirementsSince(t: Tx, since: number): number {
  const query = qb
    .selectFrom('rematch_retirement')
    .select((eb) => eb.fn.countAll<number>().as('count'))
    .where('retired_at', '>', since);
  return first(t, query)?.count ?? 0;
}

/** Efface les retraits sortis de la fenêtre : la table reste à la taille d'une journée de retraits. */
export function pruneRematchRetirements(t: Tx, before: number): void {
  run(t, qb.deleteFrom('rematch_retirement').where('retired_at', '<=', before));
}
