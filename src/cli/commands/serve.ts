import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { FastifyInstance } from 'fastify';
import { createDeps, systemClock } from '#app';
import { scheduleCheckpoints } from '#audit/checkpoint-schedule.js';
import type { Config } from '#config/schema.js';
import { readSecretFile } from '#config/secret-file.js';
import { parseMasterKey } from '#crypto/master-key.js';
import { type Db, databasePath, isInitialized, openDatabase, ping } from '#db/connection.js';
import { migrateDatabase } from '#db/migrations.js';
import { activeAuditKey } from '#db/repos/signing-keys.js';
import { LockmasterError } from '#domain/errors.js';
import { registerRoutes } from '#http/routes.js';
import { buildServer } from '#http/server.js';
import type { Logger } from '#log';
import { EventLoopMonitor } from '#process/event-loop.js';
import { installProcessHandlers } from '#process/lifecycle.js';
import { createSignerClient } from '#signer-client/client.js';
import { purgeTmpDirectory } from '#storage/tmp-purge.js';
import { type CommandContext, loadContextConfig } from '../context.js';
import { createServeServices } from './serve-services.js';
import type { ServeServiceOptions } from './serve-services.types.js';

// `lockmaster serve` : refuse de démarrer sans clé maîtresse valide, base initialisée ni clé d'audit
// active (code 78, « exécuter lockmaster init »), puis sert l'API et les sondes jusqu'à SIGTERM, en
// faisant signer les points de contrôle de l'audit (SEC-21).

const RUN_INIT = 'exécuter lockmaster init';
const EVENT_LOOP_THRESHOLD_MS = 1_000;
// Inférieur au délai d'arrêt de Docker (10 s) et de systemd (TimeoutStopSec, 90 s par défaut).
const SHUTDOWN_TIMEOUT_MS = 8_000;

function notInitialized(reason: string): LockmasterError {
  return new LockmasterError('NOT_INITIALIZED', `${reason} : ${RUN_INIT}`);
}

/** Contrôles avant démarrage : clé maîtresse lisible et valide, base initialisée, clé d'audit active. */
export function preflight(config: Config): Db {
  const keyFile = config.security.master_key_file;
  if (!existsSync(keyFile)) throw notInitialized(`clé maîtresse absente (${keyFile})`);
  parseMasterKey(readSecretFile(keyFile));
  const path = databasePath(config.server.data_dir);
  if (!existsSync(path)) throw notInitialized(`base absente (${path})`);
  const db = openDatabase(path, { create: false });
  try {
    if (!isInitialized(db)) throw notInitialized(`base non initialisée (${path})`);
    // Seul écrivain de la base : les migrations en attente s'appliquent au démarrage.
    migrateDatabase(db, systemClock.now().getTime());
    if (activeAuditKey(db) === null) throw notInitialized("aucune clé d'audit active");
  } catch (error) {
    db.close();
    throw error;
  }
  return db;
}

/**
 * Écoute sur le serveur HTTP sous-jacent plutôt que par `app.listen()` : sur 0.0.0.0, Fastify
 * énumère les interfaces réseau (netlink) pour journaliser ses adresses, ce que lockmaster.service
 * interdit (RestrictAddressFamilies) et qui arrêterait le processus. `app.close()` ferme ce serveur.
 */
async function listen(app: FastifyInstance, address: Config['http']['listen']): Promise<void> {
  await app.ready();
  await new Promise<void>((resolve, reject) => {
    app.server.once('error', reject);
    app.server.listen({ host: address.host, port: address.port }, () => {
      app.server.off('error', reject);
      resolve();
    });
  });
}

export interface RunningServer {
  logger: Logger;
  stop(): Promise<void>;
}

export async function startServer(config: Config, options: ServeServiceOptions = {}): Promise<RunningServer> {
  const deps = createDeps(config);
  const db = preflight(config);
  // Après les contrôles de démarrage (data_dir est bien une installation), avant la file de jobs et
  // l'écoute HTTP : restes d'un arrêt brutal (docs/08 §4 bis).
  try {
    await purgeTmpDirectory({ dir: join(config.server.data_dir, 'tmp'), clock: deps.clock, logger: deps.logger });
  } catch (error) {
    db.close();
    throw error;
  }
  const monitor = new EventLoopMonitor({ thresholdMs: EVENT_LOOP_THRESHOLD_MS });
  // Annule une demande de signature en cours à l'arrêt : sinon SIGTERM attendrait signer.timeout.
  const stopping = new AbortController();
  const signer = createSignerClient({
    socketPath: config.signer.socket,
    timeoutMs: config.signer.timeout,
    signal: stopping.signal,
  });
  const checkpoints = scheduleCheckpoints({ db, signer, clock: deps.clock, logger: deps.logger });
  const services = createServeServices(deps, db, signer, options);
  monitor.start();
  try {
    const app = await buildServer(deps, {
      readinessChecks: [() => monitor.healthy(), () => ping(db), () => services.scanners.clamavReady()],
      access: services.access,
      webAccess: services.web.access,
      register: (instance) => {
        const { auth, identity } = services.web;
        return registerRoutes(instance, { api: services.api, auth, identity });
      },
    });
    await listen(app, config.http.listen);
    deps.logger.info({ event: 'server.listening', ...config.http.listen }, 'lockmaster listening');
    checkpoints.start();
    services.scanners.start();
    services.jobs.start();
    services.pipelineJobs.start();
    services.grypeJobs?.start();
    services.rematchJobs.start();
    services.startTargetChecks();
    services.startFeedsRefresh();
    services.startReviewSlaChecks();
    services.web.sessionPurge.start();
    services.web.requestSweep.start();
    // Premier passage tout de suite : il signe le premier point (après init) ou un point dû.
    void checkpoints.tick();
    return {
      logger: deps.logger,
      stop: async () => {
        const closing = app.close();
        // Hors app.listen(), Fastify ne ferme pas lui-même les connexions keep-alive inactives.
        app.server.closeIdleConnections();
        await closing;
        stopping.abort();
        services.stopTargetChecks();
        services.stopFeedsRefresh();
        services.stopReviewSlaChecks();
        services.web.sessionPurge.stop();
        services.web.requestSweep.stop();
        await services.scanners.stop();
        await services.jobs.stop();
        await services.pipelineJobs.stop();
        await services.grypeJobs?.stop();
        await services.rematchJobs.stop();
        await services.closeAnalyzer();
        await checkpoints.stop();
        monitor.stop();
        db.close();
      },
    };
  } catch (error) {
    stopping.abort();
    await services.scanners.stop();
    await services.jobs.stop();
    await services.pipelineJobs.stop();
    await services.grypeJobs?.stop();
    await services.rematchJobs.stop();
    await services.closeAnalyzer();
    await checkpoints.stop();
    monitor.stop();
    db.close();
    throw error;
  }
}

export async function serveCommand(ctx: CommandContext): Promise<number> {
  const running = await startServer(loadContextConfig(ctx));
  installProcessHandlers({
    process,
    exit: (code) => process.exit(code),
    logger: running.logger,
    onShutdown: running.stop,
    shutdownTimeoutMs: SHUTDOWN_TIMEOUT_MS,
  });
  // Le processus se termine par les gestionnaires de signaux (crash-only).
  return new Promise<number>(() => {});
}
