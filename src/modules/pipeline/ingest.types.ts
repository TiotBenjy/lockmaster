import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PackageState } from '#db/repos/packages.types.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import type { FormatLimits } from '#formats/common/limits.js';
import type { BlobFiles, BlobRemover, BlobStore, BlobWriter, DiskSpace } from '#storage/types.js';
import type { BlobClaims, UploadQuota } from './limits.js';
import type { PackageAnalyzer } from './sandbox/types.js';

// Types de la réception d'un paquet (docs/04 §2.1 et §2.2). Le code est dans ingest.ts.

export interface IngestDeps {
  db: Db;
  blobs: BlobStore & BlobWriter & BlobRemover & BlobFiles;
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  /** http.max_upload_bytes : l'écriture s'arrête au-delà. */
  maxUploadBytes: number;
  /** Limites des parseurs, construites depuis `[limits]` de la configuration. */
  formatLimits: FormatLimits;
  /** Analyse du paquet reçu hors du fil principal (pool de workers, docs/01 §4). */
  analyzer: PackageAnalyzer;
  /** limits.upload_bytes_per_principal_per_day. */
  quota: UploadQuota;
  disk: DiskSpace;
  /** limits.min_free_disk_bytes : en dessous, un upload est refusé (503) ou interrompu. */
  minFreeDiskBytes: number;
  claims: BlobClaims;
}

/** Appelant de l'upload. */
export interface Uploader {
  userId: string;
  /** Acteur d'audit (`token:<id>`). */
  actor: string;
  ip: string | null;
  /**
   * Relit le jeton, le compte et ses droits juste avant l'enregistrement : un jeton révoqué pendant
   * l'envoi du corps (jusqu'à http.request_timeout) n'enregistre rien.
   */
  stillAllowed(): boolean;
}

export interface IngestInput {
  repoName: string;
  body: AsyncIterable<Uint8Array>;
  uploader: Uploader;
  /** En-tête X-Lockmaster-Expected-SHA256, vérifié avant stockage. */
  expectedSha256?: string;
  signal?: AbortSignal;
}

export interface IngestResult {
  packageId: string;
  state: PackageState;
  /** Faux si le même contenu existait déjà sous la même identité (upload idempotent). */
  created: boolean;
}
