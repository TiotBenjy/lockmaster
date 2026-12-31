// Types des tables de flux de sécurité (docs/05 kev, epss, feed_state). Le code est dans feeds.ts.

export interface FeedStateRecord {
  name: string;
  version: string | null;
  fetchedAt: number | null;
  sha256: string | null;
}

export interface KevRow {
  cveId: string;
  dateAdded: string;
  dueDate: string;
  ransomware: boolean;
}

export interface EpssRow {
  cveId: string;
  score: number;
  percentile: number;
}

/** Enrichissement d'une vulnérabilité ; `inKev` vaut null tant que le catalogue n'a jamais été chargé. */
export interface VulnEnrichment {
  inKev: boolean | null;
  epss: number | null;
  epssPercentile: number | null;
}
