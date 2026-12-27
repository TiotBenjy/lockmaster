import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PackageState } from '#db/repos/packages.types.js';
import type { IdGenerator } from '#domain/id.js';
import type { Clock } from '#domain/ports.js';
import type { BlobStore, BlobWriter } from '#storage/types.js';

// Types de la réception d'un paquet (docs/04 §2.1 et §2.2). Le code est dans ingest.ts.

export interface IngestDeps {
  db: Db;
  blobs: BlobStore & BlobWriter;
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  /** http.max_upload_bytes : l'écriture s'arrête au-delà. */
  maxUploadBytes: number;
  /**
   * Drapeau de test de M3 (supprimé en M4) : le paquet reçu passe directement à `approved`, entre dans
   * le premier canal et un job de publication est mis en file. Fixé par le code qui assemble les
   * dépendances des tests e2e, jamais par la configuration ni par une variable d'environnement (A9).
   */
  approveWithoutScanForTests: boolean;
}

/** Appelant de l'upload : compte propriétaire et acteur d'audit (`token:<id>`). */
export interface Uploader {
  userId: string;
  actor: string;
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
