import { join } from 'node:path';
import type { Deps } from '#app';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import type { ApiAccess } from '#auth/api-access.types.js';
import type { PublishTarget as TargetConfig } from '#config/schema.js';
import type { Db } from '#db/connection.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { createIdGenerator } from '#domain/id.js';
import type { ApiServices } from '#http/api/types.js';
import { JobRunner } from '#jobs/runner.js';
import { ingestPackage } from '#pipeline/ingest.js';
import type { IngestDeps } from '#pipeline/ingest.types.js';
import { PUBLISH_JOB_KIND, publishJobHandler, RESYNC_JOB_KIND, resyncJobHandler } from '#publish/job.js';
import { KeyedLocks } from '#publish/locks.js';
import { LocalTarget } from '#publish/targets/local.js';
import type { PublishTarget } from '#publish/targets/types.js';
import type { PublishDeps } from '#publish/types.js';
import type { SignerClient } from '#signer-client/client.js';
import { FsBlobs } from '#storage/fs-blobs.js';

// Assemblage des services de `serve` (docs/01 §6, D) : blobs, contrôle d'accès de l'API, réception des
// paquets, publication et file de jobs. Un seul jeu de verrous de publication pour tout le processus.

export interface ServeServiceOptions {
  /**
   * Drapeau de test de M3 (supprimé en M4) : approuve un paquet reçu sans scan. Passé seulement par les
   * tests e2e qui démarrent le serveur dans leur processus ; aucune option de la CLI, de la configuration
   * ni de l'environnement ne le pose (A9).
   */
  approveWithoutScanForTests?: boolean;
}

export interface ServeServices {
  access: ApiAccess;
  api: ApiServices;
  jobs: JobRunner;
}

/** Cibles de publication de la configuration ; une cible rsync (M9) empêche le démarrage. */
function publishTargets(targets: readonly TargetConfig[]): PublishTarget[] {
  return targets.map((target) => {
    if (target.kind !== 'local') {
      throw new LockmasterError('CONFIG_INVALID', `cible ${target.name} : le type rsync n'est pas encore disponible`);
    }
    return new LocalTarget({ name: target.name, root: target.path });
  });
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

  const publishDeps: PublishDeps = {
    db,
    transaction: (fn) => tx(db, fn),
    recorder,
    signer,
    blobs,
    targets: publishTargets(config.publish.targets),
    clock,
    logger,
    stagingDir: join(dataDir, 'staging'),
    generationsKept: config.publish.generations_kept,
    validUntilDays: config.publish.valid_until_days,
    actor: 'system',
    locks: new KeyedLocks(),
  };
  const handlers = {
    [PUBLISH_JOB_KIND]: publishJobHandler(publishDeps, newId),
    [RESYNC_JOB_KIND]: resyncJobHandler(publishDeps),
  };
  const jobs = new JobRunner({ db, clock, logger, handlers });

  const ingestDeps: IngestDeps = {
    db,
    blobs,
    recorder,
    clock,
    newId,
    maxUploadBytes: config.http.max_upload_bytes,
    approveWithoutScanForTests: options.approveWithoutScanForTests === true,
  };
  const api: ApiServices = {
    async uploadPackage(input) {
      const result = await ingestPackage(ingestDeps, input);
      // Un job de publication a pu être mis en file : l'exécuteur le prend sans attendre son prochain tour.
      jobs.notify();
      return result;
    },
    maxUploadBytes: config.http.max_upload_bytes,
    uploadsPerPrincipal: config.limits.uploads_concurrent_per_principal,
  };
  const access = createApiAccess({ db, clock, maxDirectoryStalenessMs: config.auth.directory.max_staleness });
  return { access, api, jobs };
}
