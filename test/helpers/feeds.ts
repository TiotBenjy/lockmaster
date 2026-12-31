import { gzipSync } from 'node:zlib';

// Flux KEV et EPSS synthétiques, à la forme des fichiers officiels (docs/04 §6) : quelques entrées, aucune
// donnée réelle recopiée.

export interface KevEntryInput {
  readonly cveID: string;
  readonly dateAdded?: string;
  readonly dueDate?: string;
  readonly knownRansomwareCampaignUse?: string;
}

export function kevJson(entries: readonly KevEntryInput[], top: Record<string, unknown> = {}): Uint8Array {
  const vulnerabilities = entries.map((entry) => ({
    vendorProject: 'Exemple',
    product: 'Produit',
    vulnerabilityName: 'Vulnérabilité de test',
    dateAdded: '2026-01-02',
    shortDescription: 'Description de test.',
    requiredAction: 'Appliquer le correctif.',
    dueDate: '2026-01-23',
    notes: '',
    ...entry,
  }));
  const catalog = {
    title: 'CISA Catalog of Known Exploited Vulnerabilities',
    catalogVersion: '2026.12.30',
    dateReleased: '2026-12-30T15:00:00.000Z',
    count: vulnerabilities.length,
    vulnerabilities,
    ...top,
  };
  return new TextEncoder().encode(JSON.stringify(catalog));
}

/** KEV de `count` entrées CVE-2026-1000, CVE-2026-1001... */
export function kevOf(count: number): Uint8Array {
  return kevJson(Array.from({ length: count }, (_, index) => ({ cveID: `CVE-2026-${1000 + index}` })));
}

export const EPSS_COMMENT = '#model_version:v2025.03.14,score_date:2026-12-31T12:55:00Z';

/** Texte CSV EPSS : ligne de commentaire, en-tête, lignes. */
export function epssCsv(rows: readonly string[], comment: string = EPSS_COMMENT): string {
  return [comment, 'cve,epss,percentile', ...rows, ''].join('\n');
}

export function epssGzip(rows: readonly string[], comment?: string): Uint8Array {
  return new Uint8Array(gzipSync(epssCsv(rows, comment)));
}

/** EPSS gzip de `count` lignes CVE-2026-1000, CVE-2026-1001... */
export function epssOf(count: number): Uint8Array {
  const rows = Array.from({ length: count }, (_, index) => `CVE-2026-${1000 + index},0.00043,0.12`);
  return epssGzip(rows);
}
