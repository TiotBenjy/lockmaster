import { join } from 'node:path';
import type { Deps } from '#app';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { ClamavCanary } from '#scan/clamav-canary.js';
import { ClamavHealth } from '#scan/clamav-health.js';
import { createClamdScanner } from '#scan/clamd.js';
import { GatedMalwareScanner } from '#scan/gated-scanner.js';
import { createGrypeScanner } from '#scan/grype.js';
import { currentDatabaseDir } from '#scan/grype-database.js';
import { SerialVulnScanner } from '#scan/serial-vuln-scanner.js';
import type { GrypeOptions } from '#scan/types.js';
import type { ServeScanners, ServeServiceOptions } from './serve-services.types.js';

// Analyseurs de `serve` (docs/04 §2.3 et §2.4) : clamd surveillé (sonde des limites, âge des signatures,
// canari SEC-14) et Grype, une analyse à la fois. Les tests qui démarrent le serveur dans leur processus passent leurs faux.

/** Client d'analyse : la base installée (lien `current` basculé par grype.db_update), pas la racine de db_dir. */
export function grypeScannerOptions(deps: Deps): GrypeOptions {
  const { grype } = deps.config.scanners;
  return {
    binary: grype.binary,
    dbDir: currentDatabaseDir(grype.db_dir),
    workDir: join(deps.config.server.data_dir, 'tmp'),
    timeoutMs: grype.timeout,
    maxDbAgeMs: grype.max_db_age,
    clock: deps.clock,
    random: deps.random,
  };
}

export function createServeScanners(deps: Deps, options: ServeServiceOptions): ServeScanners {
  const { config, clock, logger } = deps;
  const clamav = config.scanners.clamav;
  const malware =
    options.scanners?.malware ??
    createClamdScanner({
      address: clamav.address,
      timeoutMs: clamav.timeout,
      maxStreamBytes: clamav.max_stream_bytes,
    });
  const vulns = options.scanners?.vulns ?? createGrypeScanner(grypeScannerOptions(deps));
  const health = new ClamavHealth(
    malware,
    {
      maxStreamBytes: clamav.max_stream_bytes,
      maxFiles: DEFAULT_LIMITS.maxInstalledFiles,
      maxSignatureAgeMs: clamav.max_signature_age,
      checkIntervalMs: clamav.canary_interval,
    },
    clock,
    logger,
  );
  // La sonde parle à clamd directement ; le pipeline et le canari passent par la borne de la taille éprouvée.
  const gated = new GatedMalwareScanner(malware, health);
  const canary = new ClamavCanary({
    scanner: gated,
    limits: health,
    intervalMs: clamav.canary_interval,
    clock,
    logger,
  });
  return {
    malware: gated,
    vulns: new SerialVulnScanner(vulns),
    clamavReady: () => health.limitsVerified() && canary.passed(),
    clamavEpoch: () => canary.epoch(),
    start: () => {
      health.start();
      canary.start();
    },
    stop: async () => {
      await canary.stop();
      await health.stop();
    },
  };
}
