import type { AccountRecord } from '#db/repos/accounts.types.js';

// Période d'attente après la création ou l'élévation d'un compte (SEC-08) : pendant 24 heures, il ne prend aucune
// décision à 4 yeux. Un compte monté pour s'approuver soi-même laisse ainsi le temps d'être remarqué.

export const ELEVATION_COOLDOWN_MS = 24 * 3600 * 1000;

export function isRecentlyElevated(account: Pick<AccountRecord, 'createdAt' | 'elevatedAt'>, now: number): boolean {
  const lastChange = Math.max(account.createdAt, account.elevatedAt ?? 0);
  return now - lastChange < ELEVATION_COOLDOWN_MS;
}
