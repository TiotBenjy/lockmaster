import type { ValidityWindow } from './validity.types.js';

// Seuils de la validité d'une génération. Ce sont des parts de sa durée, jamais des durées fixes : la validité
// va de 1 à 30 jours (publish.valid_until_days), et une marge d'un jour dépasserait déjà la plus courte.

/** Part écoulée à partir de laquelle la génération est renouvelée (docs/03 §2.4). */
export const RENEWAL_RATIO = 0.5;

/**
 * Part écoulée à partir de laquelle une génération n'est plus renvoyée (elle est reconstruite), et est signalée
 * si elle est encore servie. Plus grande que RENEWAL_RATIO : une génération pas encore à renouveler est toujours
 * renvoyable.
 */
export const LATE_RATIO = 0.75;

export function hasElapsed(window: ValidityWindow, ratio: number, now: number): boolean {
  return now >= window.createdAt + (window.expiresAt - window.createdAt) * ratio;
}
