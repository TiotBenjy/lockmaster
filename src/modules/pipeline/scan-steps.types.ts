import type { ContentInventory } from '#domain/content-inventory.js';
import type { PolicyFinding } from '#domain/policy.types.js';
import type { VulnFinding, VulnReport } from '#scan/types.js';

// Types des étapes d'analyse du pipeline (docs/04 §2.3 et §2.4). Le code est dans scan-steps.ts.

/** Verdict antivirus d'un flux : `raw` pour le fichier reçu, sinon le nom du flux interne décompressé. */
export interface StreamVerdict {
  readonly stream: string;
  readonly signature: string | null;
}

export type ClamavOutcome =
  | {
      readonly kind: 'clean';
      readonly streams: readonly StreamVerdict[];
      readonly inventory: ContentInventory;
      /** `<moteur>/<version de la base>`, null si clamd ne l'a pas donnée. */
      readonly signatureVersion: string | null;
    }
  | {
      readonly kind: 'malware';
      readonly streams: readonly StreamVerdict[];
      readonly signature: string;
      readonly stream: string;
      readonly signatureVersion: string | null;
    };

/** Constat CVE enrichi : ce qui est enregistré et ce que reçoit la politique. */
export interface EnrichedFinding {
  readonly finding: VulnFinding;
  readonly policy: PolicyFinding;
}

export interface GrypeOutcome {
  readonly report: VulnReport;
  readonly findings: readonly EnrichedFinding[];
}
