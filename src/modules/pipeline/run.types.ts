import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { RejectionCause } from '#db/repos/packages.types.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import type { FormatLimits } from '#formats/common/limits.js';
import type { Logger } from '#log';
import type { MalwareScanner, VulnScanner } from '#scan/types.js';
import type { BlobFiles } from '#storage/types.js';
import type { PackageAnalyzer } from './sandbox/types.js';

// Types de l'orchestration du pipeline (docs/04 §1 et §2). Le code est dans run.ts.

export interface PipelineDeps {
  db: Db;
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  logger: Logger;
  blobs: BlobFiles;
  analyzer: PackageAnalyzer;
  formatLimits: FormatLimits;
  malware: MalwareScanner;
  /** Une analyse à la fois (SerialVulnScanner), partagée avec le re-matching. */
  vulns: VulnScanner;
  /** Vrai une fois la sonde de limites de clamd et le canari réussis ; sinon l'antivirus échoue (fail closed). */
  clamavReady: () => boolean;
  /** Époque de disponibilité de l'antivirus (canari SEC-14) : lue au début et à la fin de l'antivirus. */
  clamavEpoch: () => number;
  /** Réveille l'exécuteur de jobs (publication mise en file). */
  notifyJobs: () => void;
}

/** Issue d'un passage du pipeline sur un paquet. */
export type PipelineOutcome =
  | { readonly status: 'skipped'; readonly state: string }
  | { readonly status: 'rejected'; readonly cause: Exclude<RejectionCause, 'human'> }
  | { readonly status: 'pending_review' }
  | { readonly status: 'approved'; readonly channel: string };
