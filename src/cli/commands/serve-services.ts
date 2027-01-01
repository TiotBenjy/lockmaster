import { join } from 'node:path';
import type { Deps } from '#app';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { SESSIONS_PURGE_JOB_KIND } from '#auth/session-purge.js';
import type { Config } from '#config/schema.js';
import type { Db } from '#db/connection.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { DEFAULT_LIMITS, type FormatLimits } from '#formats/common/limits.js';
import { parseDailyTime } from '#jobs/daily.js';
import { JobRunner } from '#jobs/runner.js';
import { createOutboundHttp } from '#net/client.js';
import { failAbandonedRun } from '#pipeline/abandoned-run.js';
import { indexCostJobHandler } from '#pipeline/index-cost-job.js';
import type { IngestDeps } from '#pipeline/ingest.types.js';
import { BlobClaims, UploadQuota } from '#pipeline/limits.js';
import { createRematchSchedule, rematchJobHandler } from '#pipeline/rematch.js';
import { resignJobHandler } from '#pipeline/resign.js';
import { reportOverdueReviews } from '#pipeline/review.js';
import { pipelineJobHandler } from '#pipeline/run.js';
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
import { RenewalSchedule } from '#publish/renewal-schedule.js';
import { RETIRE_JOB_KIND, retireJobHandler } from '#publish/retire-job.js';
import type { PublishDeps } from '#publish/types.js';
import type { VerifyDeps } from '#publish/verify.types.js';
import {
  createVulnDatabaseSchedule,
  GRYPE_DB_UPDATE_JOB_KIND,
  grypeDbUpdateJobHandler,
} from '#scan/feeds/grype-job.js';
import { FEEDS_REFRESH_JOB_KIND } from '#scan/feeds/job.js';
import { createFeedsRefresh } from '#scan/feeds/service.js';
import type { FeedsJobDeps, VulnDatabaseSchedule } from '#scan/feeds/types.js';
import { createGrypeDatabaseUpdater } from '#scan/grype-database.js';
import type { GrypeDatabaseOptions } from '#scan/grype-database.types.js';
import type { SignerClient } from '#signer-client/client.js';
import { createDiskSpace } from '#storage/disk-space.js';
import { FsBlobs } from '#storage/fs-blobs.js';
import { createApiServices } from '../api-services.js';
import { publishTargets, targetEndpoints } from '../targets.js';
import { createJobLanes } from './serve-lanes.js';
import { rematchRetirement } from './serve-rematch.js';
import { createServeScanners } from './serve-scanners.js';
import type { ServeServiceOptions, ServeServices } from './serve-services.types.js';
import { createServeWeb } from './serve-web.js';

// Assemblage des services de `serve` (docs/01 §6, D) : blobs, contrôle d'accès de l'API, réception des
// paquets, publication, vérification des cibles, flux KEV et EPSS, et file de jobs. Un seul jeu de verrous de publication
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

interface GrypeDatabaseLane {
  readonly schedule: VulnDatabaseSchedule;
  readonly runner: JobRunner;
}

/**
 * Mise à jour de la base Grype (SEC-15) : job grype.db_update mis en file par feeds.refresh et traité par son
 * propre exécuteur, pour qu'un long téléchargement ne retarde pas la publication. Absente si
 * `scanners.grype.auto_update` est faux ou en mode hors ligne, la base venant alors d'un import.
 */
function grypeDatabaseLane(
  deps: Deps,
  db: Db,
  recorder: SqliteAuditLog,
  newId: () => string,
  databasesUpdated: () => void,
) {
  const { config, clock, logger } = deps;
  const { grype } = config.scanners;
  if (!grype.auto_update || config.feeds.offline) return undefined;
  const updaterOptions: GrypeDatabaseOptions = {
    binary: grype.binary,
    rootDir: grype.db_dir,
    workDir: join(config.server.data_dir, 'tmp'),
    timeoutMs: grype.update_timeout,
    maxDbAgeMs: grype.max_db_age,
    dbUpdateUrl: grype.db_update_url,
    db,
    recorder,
    clock,
    random: deps.random,
    logger,
  };
  const hasCaCertificate = grype.db_ca_cert !== '';
  const updater = createGrypeDatabaseUpdater(
    hasCaCertificate ? { ...updaterOptions, dbCaCert: grype.db_ca_cert } : updaterOptions,
  );
  const handlers = { [GRYPE_DB_UPDATE_JOB_KIND]: grypeDbUpdateJobHandler({ updater, logger, databasesUpdated }) };
  const runner = new JobRunner({ db, clock, logger, handlers });
  const schedule = createVulnDatabaseSchedule({
    db,
    clock,
    newId,
    rootDir: grype.db_dir,
    notify: () => runner.notify(),
  });
  const lane: GrypeDatabaseLane = { schedule, runner };
  return lane;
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
  // Re-matching CVE (docs/04 §5) : mis en file au bout de la mise à jour des bases, par grype.db_update ou, sans
  // mise à jour en ligne de la base Grype, par feeds.refresh.
  const databasesUpdated = () => rematchSchedule.enqueue();
  const refreshAt = parseDailyTime(config.feeds.refresh_at);
  const feedsJobDeps: FeedsJobDeps = {
    db,
    http: createOutboundHttp(),
    recorder,
    clock,
    logger,
    offline: config.feeds.offline,
    databasesUpdated,
    sources: {
      kevUrl: config.feeds.kev_url,
      epssUrl: config.feeds.epss_url,
      redirectHosts: config.feeds.redirect_hosts,
      timeoutMs: config.feeds.timeout,
    },
  };
  const grypeLane = grypeDatabaseLane(deps, db, recorder, newId, databasesUpdated);
  const feeds = createFeedsRefresh({
    jobDeps: grypeLane === undefined ? feedsJobDeps : { ...feedsJobDeps, vulnDatabase: grypeLane.schedule },
    newId,
    refreshAt,
    notifyJobs: () => jobs.notify(),
  });
  const analyzer = new WorkerPool({
    size: config.limits.analysis_workers,
    maxQueued: config.limits.analysis_workers * QUEUED_ANALYSES_PER_WORKER,
    heapMb: config.limits.analysis_heap_mb,
    deadlineMs: config.limits.analysis_timeout,
  });
  const scanners = createServeScanners(deps, options);
  const analysisDeps = {
    db,
    recorder,
    clock,
    newId,
    logger,
    blobs,
    analyzer,
    formatLimits: formatLimits(config),
    malware: scanners.malware,
    clamavReady: () => scanners.clamavReady(),
    clamavEpoch: () => scanners.clamavEpoch(),
    notifyJobs: () => jobs.notify(),
  };
  const pipeline = pipelineJobHandler({ ...analysisDeps, vulns: scanners.vulns });
  const storageDeps = {
    disk: createDiskSpace(dataDir),
    minFreeDiskBytes: config.limits.min_free_disk_bytes,
    // Communs à la réception et à la re-signature : aucune ne supprime un blob que l'autre est en train d'écrire.
    claims: new BlobClaims(),
  };
  const resign = resignJobHandler({ ...analysisDeps, ...storageDeps, signer, inspector: analyzer });
  const web = createServeWeb({ deps, db, recorder, newId, notifyJobs: () => jobs.notify() });
  const main = {
    [FEEDS_REFRESH_JOB_KIND]: feeds.handler,
    [PUBLISH_JOB_KIND]: publishJobHandler(publishDeps, newId),
    [RESYNC_JOB_KIND]: resyncJobHandler(publishDeps, newId),
    [VERIFY_JOB_KIND]: verifyJobHandler({ publish: publishDeps, verify: verifyDeps, endpoints, newId }),
    [RETIRE_JOB_KIND]: retireJobHandler(publishDeps, newId),
    [SESSIONS_PURGE_JOB_KIND]: web.sessionPurge.handler,
  };
  const unlimitedRetryKinds = [RETIRE_JOB_KIND];
  const priorityKinds = [RETIRE_JOB_KIND];
  const promptResumeKinds = [RETIRE_JOB_KIND];
  const pipelineReady = () => scanners.clamavReady();
  // Même analyseur que le pipeline (SerialVulnScanner) : une seule analyse Grype à la fois.
  const rematch = rematchJobHandler({
    db,
    recorder,
    clock,
    newId,
    logger,
    vulns: scanners.vulns,
    retirement: rematchRetirement({ recorder, newId }),
    notifyJobs: () => jobs.notify(),
  });
  const { jobs, pipelineJobs, rematchJobs } = createJobLanes({
    db,
    clock,
    logger,
    main,
    pipeline,
    pipelineAbandoned: failAbandonedRun({ recorder, newId }),
    resign,
    indexCosts: indexCostJobHandler(analysisDeps),
    pipelineReady,
    rematch,
    unlimitedRetryKinds,
    priorityKinds,
    promptResumeKinds,
  });
  const rematchSchedule = createRematchSchedule({
    db,
    clock,
    newId,
    cycleAt: refreshAt,
    logger,
    notify: () => rematchJobs.notify(),
  });
  /** Un envoi met en file son analyse ; une décision, sa publication : les deux exécuteurs sont réveillés. */
  const notifyAllJobs = () => {
    jobs.notify();
    pipelineJobs.notify();
  };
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
    ...storageDeps,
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
    notifyJobs: notifyAllJobs,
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
  const renewals = new RenewalSchedule({ publish: publishDeps, newId, notifyJobs: () => jobs.notify() });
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
    pipelineJobs,
    grypeJobs: grypeLane?.runner,
    rematchJobs,
    startTargetChecks() {
      checkTimer = setInterval(enqueueTargetChecks, config.publish.verify_interval);
      checkTimer.unref();
      renewals.start();
    },
    stopTargetChecks() {
      clearInterval(checkTimer);
      renewals.stop();
    },
    startFeedsRefresh: () => feeds.start(),
    stopFeedsRefresh: () => feeds.stop(),
    startReviewSlaChecks() {
      reviewSlaTimer = setInterval(checkReviewSla, REVIEW_SLA_CHECK_INTERVAL_MS);
      reviewSlaTimer.unref();
    },
    stopReviewSlaChecks() {
      clearInterval(reviewSlaTimer);
    },
    closeAnalyzer: () => analyzer.close(),
    web,
    scanners,
  };
}
