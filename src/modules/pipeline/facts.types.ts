import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { ContentInventory } from '#domain/content-inventory.js';
import type { ParsedPackage } from '#domain/package.js';

// Types du calcul des faits de la politique. Le code est dans facts.ts.

/** Paquet évalué : sa ligne en base, sa lecture par l'analyseur et ce qu'ont relevé les analyses. */
export interface FactsSubject {
  readonly id: string;
  readonly repo: RepositoryRecord;
  readonly parsed: ParsedPackage;
  readonly inventory: ContentInventory;
  /** `VulnReport.distroEndOfLife` de l'analyse CVE de ce passage. */
  readonly distroEndOfLife: boolean;
}
