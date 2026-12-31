import { join } from 'node:path';
import type { Deps } from '#app';
import { ClamavHealth } from '#scan/clamav-health.js';
import { createClamdScanner } from '#scan/clamd.js';
import { createGrypeScanner } from '#scan/grype.js';
import { SerialVulnScanner } from '#scan/serial-vuln-scanner.js';
import type { ServeScanners, ServeServiceOptions } from './serve-services.types.js';

// Analyseurs de `serve` (docs/04 §2.3 et §2.4) : clamd surveillé (sonde des limites, âge des signatures) et
// Grype, une analyse à la fois. Les tests qui démarrent le serveur dans leur processus passent leurs faux.

export function createServeScanners(deps: Deps, options: ServeServiceOptions): ServeScanners {
  const { config, clock, logger } = deps;
  const clamav = config.scanners.clamav;
  const grype = config.scanners.grype;
  const malware =
    options.scanners?.malware ??
    createClamdScanner({
      address: clamav.address,
      timeoutMs: clamav.timeout,
      maxStreamBytes: clamav.max_stream_bytes,
    });
  const vulns =
    options.scanners?.vulns ??
    createGrypeScanner({
      binary: grype.binary,
      dbDir: grype.db_dir,
      workDir: join(config.server.data_dir, 'tmp'),
      timeoutMs: grype.timeout,
      maxDbAgeMs: grype.max_db_age,
      clock,
      random: deps.random,
    });
  const health = new ClamavHealth(
    malware,
    {
      maxStreamBytes: clamav.max_stream_bytes,
      maxSignatureAgeMs: clamav.max_signature_age,
      checkIntervalMs: clamav.canary_interval,
    },
    clock,
    logger,
  );
  return {
    malware,
    vulns: new SerialVulnScanner(vulns),
    clamavReady: () => health.limitsVerified(),
    start: () => health.start(),
    stop: () => health.stop(),
  };
}
