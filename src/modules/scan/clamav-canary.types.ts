import type { PackageFormatName } from '#domain/package.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { MalwareScanner } from './types.js';

// Types du canari ClamAV (SEC-14, docs/04 §2.3). Le code est dans clamav-canary.ts.

/** `pending` avant le premier passage, puis l'issue du dernier passage complet. */
export type CanaryState = 'pending' | 'passed' | 'failed';

/** Sonde des limites de clamd (ClamavHealth) : passée avant les échantillons, sans quoi ils seraient refusés. */
export interface CanaryLimitsCheck {
  check(): Promise<void>;
  /** Génération de la preuve des limites : un canari ne vaut que pour celle où il a réussi. */
  generation(): number;
}

export interface ClamavCanaryOptions {
  /** Antivirus du pipeline (GatedMalwareScanner), celui qui analyse les paquets reçus. */
  readonly scanner: MalwareScanner;
  readonly limits: CanaryLimitsCheck;
  /** scanners.clamav.canary_interval : délai entre deux passages réussis. */
  readonly intervalMs: number;
  readonly clock: Clock;
  readonly logger: Logger;
}

/** Format dont l'échantillon n'est pas revenu FOUND, et le code stable de l'échec. */
export interface CanaryFailure {
  readonly format: PackageFormatName;
  readonly code: string;
}
