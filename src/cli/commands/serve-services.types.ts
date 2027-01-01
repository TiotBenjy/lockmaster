import type { ApiAccess } from '#auth/api-access.types.js';
import type { ApiServices } from '#http/api/types.js';
import type { JobRunner } from '#jobs/runner.js';
import type { MalwareScanner, VulnScanner } from '#scan/types.js';

// Types de l'assemblage des services de `serve`. Le code est dans serve-services.ts.

export interface ServeServiceOptions {
  /**
   * Drapeau de test de M3 (supprimé en M4) : approuve un paquet reçu sans scan. Passé seulement par les
   * tests qui démarrent le serveur dans leur processus ; aucune option de la CLI, de la configuration ni
   * de l'environnement ne le pose (A9, garde dans scripts/check-forbidden.mjs).
   */
  approveWithoutScanForTests?: boolean;
  /**
   * Analyseurs à la place de clamd et de Grype, pour les tests qui démarrent le serveur dans leur processus ;
   * le faux clamd passe lui aussi par la sonde des limites et le canari.
   */
  scanners?: Pick<ServeScanners, 'malware' | 'vulns'>;
}

/** Analyseurs du pipeline et surveillance de clamd (serve-scanners.ts). */
export interface ServeScanners {
  malware: MalwareScanner;
  vulns: VulnScanner;
  /**
   * Sonde des limites de clamd et canari (SEC-14) réussis : condition de /readyz, de la prise d'un paquet par
   * pipeline.run et de tout verdict antivirus « propre ».
   */
  clamavReady(): boolean;
  /** Époque de disponibilité de l'antivirus : une analyse qui la voit changer ne conclut pas « propre ». */
  clamavEpoch(): number;
  start(): void;
  stop(): Promise<void>;
}

export interface ServeServices {
  access: ApiAccess;
  api: ApiServices;
  jobs: JobRunner;
  /** Exécuteur du seul job pipeline.run : une analyse longue ne retarde pas les publications. */
  pipelineJobs: JobRunner;
  /** Exécuteur du seul job grype.db_update, absent si la base Grype n'est pas mise à jour en ligne. */
  grypeJobs: JobRunner | undefined;
  /** Exécuteur du seul job cve.rematch, mis en file après la mise à jour des bases (docs/04 §5). */
  rematchJobs: JobRunner;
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
  /** Analyseurs du pipeline ; leur surveillance démarre avec `serve` et conditionne /readyz. */
  scanners: ServeScanners;
}
