import type { PublishDeps } from './types.js';
import type { ValidityWindow } from './validity.types.js';

// Types du renouvellement de Valid-Until. Le code est dans renewal.ts et renewal-schedule.ts.

/** Échéance d'une génération, lue dans ses fichiers signés. */
export type GenerationExpiry =
  | { kind: 'never' }
  /**
   * Rien ne dit quand les clients refuseront la génération. `staging` : fichiers absents ou altérés. `clock` :
   * horloge antérieure à la construction, donc reculée, qui ne permet pas de mesurer la part écoulée.
   */
  | { kind: 'unknown'; cause: 'staging' | 'clock' }
  | ({ kind: 'dated' } & ValidityWindow);

/**
 * Raison d'une demande, écrite dans l'audit. `generation_purged` : l'index cite un paquet retiré, il est
 * remplacé sans attendre son échéance.
 */
export type RenewalReason = 'valid_until' | 'expiry_unknown' | 'generation_purged';

export interface RenewalScheduleOptions {
  publish: PublishDeps;
  newId: () => string;
  /** Réveille l'exécuteur des jobs après une mise en file. */
  notifyJobs: () => void;
}
