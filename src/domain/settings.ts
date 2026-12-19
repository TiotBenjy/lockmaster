// Réglages réservés (SEC-21) : les clés `audit.*` pilotent l'audit lui-même (audit.purge_in_progress
// lève le trigger audit_no_delete, docs/05) et ne s'écrivent jamais par le chemin ordinaire des
// réglages (putSetting, PATCH /settings). La purge de M9 aura sa propre fonction interne.
// Comparaison sans casse : plus stricte que le trigger, qui compare la clé exacte.

const RESERVED_PREFIXES: readonly string[] = ['audit.'];

export function isReservedSetting(key: string): boolean {
  const normalized = key.toLowerCase();
  return RESERVED_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}
