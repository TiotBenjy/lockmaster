import { join } from 'node:path';
import type { Deps } from '#app';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import type { Config } from '#config/schema.js';
import type { Db } from '#db/connection.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS, type FormatLimits } from '#formats/common/limits.js';
import { JobRunner } from '#jobs/runner.js';
import type { IngestDeps } from '#pipeline/ingest.types.js';
import { BlobClaims, UploadQuota } from '#pipeline/limits.js';
import { reportOverdueReviews } from '#pipeline/review.js';
import { WorkerPool } from '#pipeline/sandbox/pool.js';
import { createHttpProbe } from '#publish/http-probe.js';
import {
  enqueueVerify,
  PUBLISH_JOB_KIND,
  publishJobHandler,
  RESYNC_JOB_KIND,
  resyncJobHandler,
  VERIFY_JOB_KIND,
  verifyJobHandler,
} from '#publish/job.js';
import { KeyedLocks } from '#publish/locks.js';
import type { PublishDeps } from '#publish/types.js';
import type { VerifyDeps } from '#publish/verify.types.js';
import type { SignerClient } from '#signer-client/client.js';
import { createDiskSpace } from '#storage/disk-space.js';
import { FsBlobs } from '#storage/fs-blobs.js';
import { createApiServices } from '../api-services.js';
import { publishTargets, targetEndpoints } from '../targets.js';
import type { ServeServiceOptions, ServeServices } from './serve-services.types.js';

// Assemblage des services de `serve` (docs/01 §6, D) : blobs, contrôle d'accès de l'API, réception des
// paquets, publication, vérification des cibles et file de jobs. Un seul jeu de verrous de publication
// pour tout le processus.

const REVIEW_SLA_CHECK_INTERVAL_MS = 3600 * 1000;

const PROBE = { timeoutMs: 10_000, maxBytes: 16 * 1024 * 1024 };
/** Analyses en attente d'un worker, par worker : au-delà, l'upload reçoit 503 (UPLOAD_RETRY). */
const QUEUED_ANALYSES_PER_WORKER = 8;

/**
 * Limites des parseurs : la taille d'un paquet suit http.max_upload_bytes (choix de l'opérateur) ; la
 * fenêtre zstd et le dictionnaire xz prennent `[limits]` sans jamais desserrer les valeurs par défaut.
 */
function formatLimits(config: Config): FormatLimits {
  return {
    ...DEFAULT_LIMITS,
    maxPackageBytes: config.http.max_upload_bytes,
    zstdWindowLog: Math.min(DEFAULT_LIMITS.zstdWindowLog, config.limits.zstd_window_log_max),
    xzMaxDictionaryBytes: Math.min(DEFAULT_LIMITS.xzMaxDictionaryBytes, config.limits.xz_memory_limit_bytes),
  };
}

export function createServeServices(
  deps: Deps,
  db: Db,
  signer: SignerClient,
  options: ServeServiceOptions = {},
): ServeServices {
  const { config, clock, logger } = deps;
  const dataDir = config.server.data_dir;
  const blobs = new FsBlobs({ blobsDir: join(dataDir, 'blobs'), tmpDir: join(dataDir, 'tmp'), random: deps.random });
  const recorder = new SqliteAuditLog(db);
  const newId = createIdGenerator(clock, deps.random);
  const transaction: PublishDeps['transaction'] = (fn) => tx(db, fn);
  const targets = publishTargets(config.publish.targets);
  const endpoints = targetEndpoints(config.publish.targets);
  const stagingDir = join(dataDir, 'staging');

  const publishDeps: PublishDeps = {
    db,
    transaction,
    recorder,
    signer,
    blobs,
    targets,
    clock,
    logger,
    stagingDir,
    generationsKept: config.publish.generations_kept,
    validUntilDays: config.publish.valid_until_days,
    actor: 'system',
    locks: new KeyedLocks(),
  };
  const verifyDeps: VerifyDeps = {
    db,
    transaction,
    recorder,
    clock,
    logger,
    stagingDir,
    probe: createHttpProbe(PROBE),
    actor: 'system',
  };
  const handlers = {
    [PUBLISH_JOB_KIND]: publishJobHandler(publishDeps, newId),
    [RESYNC_JOB_KIND]: resyncJobHandler(publishDeps, newId),
    [VERIFY_JOB_KIND]: verifyJobHandler({ publish: publishDeps, verify: verifyDeps, endpoints, newId }),
  };
  const jobs = new JobRunner({ db, clock, logger, handlers });

  const analyzer = new WorkerPool({
    size: config.limits.analysis_workers,
    maxQueued: config.limits.analysis_workers * QUEUED_ANALYSES_PER_WORKER,
    heapMb: config.limits.analysis_heap_mb,
    deadlineMs: config.limits.analysis_timeout,
  });
  const ingestDeps: IngestDeps = {
    db,
    blobs,
    recorder,
    clock,
    newId,
    maxUploadBytes: config.http.max_upload_bytes,
    formatLimits: formatLimits(config),
    analyzer,
    quota: new UploadQuota(config.limits.upload_bytes_per_principal_per_day, clock),
    disk: createDiskSpace(dataDir),
    minFreeDiskBytes: config.limits.min_free_disk_bytes,
    claims: new BlobClaims(),
    approveWithoutScanForTests: options.approveWithoutScanForTests === true,
  };
  const access = createApiAccess({ db, clock, maxDirectoryStalenessMs: config.auth.directory.max_staleness });
  const api = createApiServices({
    db,
    recorder,
    clock,
    newId,
    access,
    ingest: ingestDeps,
    endpoints,
    notifyJobs: () => jobs.notify(),
    uploadsPerPrincipal: config.limits.uploads_concurrent_per_principal,
  });

  const targetNames = targets.map((target) => target.name);
  let checkTimer: NodeJS.Timeout | undefined;
  /** Met en file la vérification de chaque cible (un seul job en attente par cible). */
  const enqueueTargetChecks = () => {
    const now = clock.now().getTime();
    tx(db, (t) => {
      for (const target of targetNames) enqueueVerify(t, { id: newId(), target, now });
    });
    jobs.notify();
  };
  let reviewSlaTimer: NodeJS.Timeout | undefined;
  /** Revues en retard : journalisées (`review.sla_exceeded`) en attendant les notifications de M8. */
  const checkReviewSla = () => {
    try {
      reportOverdueReviews(db, logger, clock.now().getTime());
    } catch (error) {
      logger.error({ event: 'review.sla_check_failed', err: error }, 'review SLA check failed');
    }
  };
  return {
    access,
    api,
    jobs,
    startTargetChecks() {
      checkTimer = setInterval(enqueueTargetChecks, config.publish.verify_interval);
      checkTimer.unref();
    },
    stopTargetChecks() {
      clearInterval(checkTimer);
    },
    startReviewSlaChecks() {
      reviewSlaTimer = setInterval(checkReviewSla, REVIEW_SLA_CHECK_INTERVAL_MS);
      reviewSlaTimer.unref();
    },
    stopReviewSlaChecks() {
      clearInterval(reviewSlaTimer);
    },
    closeAnalyzer: () => analyzer.close(),
  };
}
