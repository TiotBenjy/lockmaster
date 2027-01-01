import type { PublishDeps } from './types.js';
import type { ValidityWindow } from './validity.types.js';

// Types du renouvellement de Valid-Until. Le code est dans renewal.ts et renewal-schedule.ts.

/** Échéance d'une génération, lue dans ses fichiers signés. */
export type GenerationExpiry =
  | { kind: 'never' }
  /** Staging absent ou altéré : rien ne dit quand les clients refuseront la génération. */
  | { kind: 'unknown' }
  | ({ kind: 'dated' } & ValidityWindow);

/** Raison d'une demande, écrite dans l'audit. */
export type RenewalReason = 'valid_until' | 'expiry_unknown';

export interface RenewalScheduleOptions {
  publish: PublishDeps;
  newId: () => string;
  /** Réveille l'exécuteur des jobs après une mise en file. */
  notifyJobs: () => void;
}
