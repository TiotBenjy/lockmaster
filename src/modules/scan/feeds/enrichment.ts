import type { Db } from '#db/connection.js';
import { vulnEnrichment } from '#db/repos/feeds.js';
import type { VulnEnrichment } from '#db/repos/feeds.types.js';

// Enrichissement des constats de l'analyse CVE par KEV et EPSS (docs/04 §2.4 et §6), pour le pipeline et le
// re-matching. Un flux que le job feeds.refresh n'a pas réussi à relire depuis FEED_MAX_AGE_MS n'est plus
// tenu pour exact : ses faits deviennent inconnus, ce qui mène une règle qui en dépend en revue plutôt qu'à
// `allow` (docs/04 §3). Une semaine laisse passer quelques nuits d'échec sans bloquer le flux des paquets.

export const FEED_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

export function enrichVulnerabilities(db: Db, cveIds: readonly string[], now: number): Map<string, VulnEnrichment> {
  return vulnEnrichment(db, cveIds, now - FEED_MAX_AGE_MS);
}
