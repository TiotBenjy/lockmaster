import type { ApiAccess } from '#auth/api-access.types.js';
import type { ApiServices } from '#http/api/types.js';
import type { JobRunner } from '#jobs/runner.js';

// Types de l'assemblage des services de `serve`. Le code est dans serve-services.ts.

export interface ServeServiceOptions {
  /**
   * Drapeau de test de M3 (supprimé en M4) : approuve un paquet reçu sans scan. Passé seulement par les
   * tests qui démarrent le serveur dans leur processus ; aucune option de la CLI, de la configuration ni
   * de l'environnement ne le pose (A9, garde dans scripts/check-forbidden.mjs).
   */
  approveWithoutScanForTests?: boolean;
}

export interface ServeServices {
  access: ApiAccess;
  api: ApiServices;
  jobs: JobRunner;
  /** Exécuteur du seul job grype.db_update, absent si la base Grype n'est pas mise à jour en ligne. */
  grypeJobs: JobRunner | undefined;
  /** Démarre et arrête la vérification périodique des cibles (publish.verify_interval). */
  startTargetChecks(): void;
  stopTargetChecks(): void;
  /** Démarre et arrête la planification du job feeds.refresh ([feeds] refresh_at). */
  startFeedsRefresh(): void;
  stopFeedsRefresh(): void;
  /** Démarre et arrête le contrôle horaire des revues en retard sur `sla.review_hours` (journal pino). */
  startReviewSlaChecks(): void;
  stopReviewSlaChecks(): void;
  /** Arrête les workers d'analyse (fin de `serve`). */
  closeAnalyzer(): Promise<void>;
}
