import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PackageDescription } from '#db/repos/packages.types.js';
import type { RepositoryRecord } from '#db/repos/repositories.js';
import type { CompletedResignature } from '#db/repos/resignature.types.js';
import type { SigningKeyRecord } from '#db/repos/signing-keys.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import type { FormatLimits } from '#formats/common/limits.js';
import type { Logger } from '#log';
import type { SignerClient } from '#signer-client/client.js';
import type { BlobFiles, BlobRemover, BlobStore, BlobWriter, DiskSpace, StoredBlob } from '#storage/types.js';
import type { BlobClaims } from './limits.js';
import type { RpmInspector } from './sandbox/types.js';
import type { ClamavOutcome, ClamavStepDeps } from './scan-steps.types.js';

// Types de la re-signature d'un RPM approuvé (docs/04 §2.5, SEC-25). Le code est dans resign.ts (job, états) et
// resign-artifact.ts (fabrication et contrôles de l'artefact).

/** Fabrication de l'artefact : aucune écriture en base. */
export interface ResignArtifactDeps extends ClamavStepDeps {
  readonly clock: Clock;
  readonly blobs: BlobStore & BlobWriter & BlobRemover & BlobFiles;
  /** Lecture complète de l'original dans un worker d'analyse, préalable à toute signature. */
  readonly inspector: RpmInspector;
  readonly formatLimits: FormatLimits;
  readonly signer: Pick<SignerClient, 'signRpmHeader' | 'ping'>;
  readonly disk: DiskSpace;
  /** limits.min_free_disk_bytes : espace qui doit rester libre une fois l'artefact écrit. */
  readonly minFreeDiskBytes: number;
}

export interface ResignDeps extends ResignArtifactDeps {
  readonly db: Db;
  readonly recorder: AuditRecorder;
  readonly newId: IdGenerator;
  readonly logger: Logger;
  /** Les mêmes que ceux de la réception : un upload du même contenu protège son blob. */
  readonly claims: BlobClaims;
  /** Réveille l'exécuteur de jobs (publication mise en file). */
  readonly notifyJobs: () => void;
}

export type RepositoryKey = Pick<SigningKeyRecord, 'id' | 'fingerprint' | 'publicKey' | 'expiresAt'>;

/** Ce qu'un essai re-signe, lu en base au début du job. */
export interface ResignTask {
  readonly packageId: string;
  /** Ce que la réception a lu et que l'approbation a jugé. */
  readonly approved: PackageDescription;
  /** sha256 et taille du contenu reçu. */
  readonly original: string;
  readonly originalSize: number;
  readonly repo: Pick<RepositoryRecord, 'id' | 'name' | 'format'>;
  readonly key: RepositoryKey;
}

/** Artefact écrit, prouvé et analysé. */
export interface ResignedArtifact {
  /** Taille et empreintes calculées à l'écriture. */
  readonly blob: StoredBlob;
  readonly clamav: ClamavOutcome;
  readonly scanStartedAt: number;
  /** Données d'index propres à l'artefact ; absentes si l'antivirus y a trouvé un malware : il n'est pas relu. */
  readonly index?: CompletedResignature['index'];
}

/** Appelé dès que le blob de l'artefact est écrit, avant tout contrôle : l'appelant saura le supprimer. */
export type ArtifactWritten = (blob: StoredBlob) => void;
