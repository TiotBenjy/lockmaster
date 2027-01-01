// Types de la sonde des limites de clamd et de la surveillance de clamav. Le code est dans clamd-probe.ts,
// clamav-health.ts et gated-scanner.ts.

/**
 * - `verified` : tout flux admis par clamd, jusqu'à `probedBytes`, est analysé en entier ou signalé ;
 * - `unsafe` : clamd répondrait « OK » sur un contenu non analysé, ou refuse presque tout ;
 * - `unverified` : sonde pas encore faite ou en échec (clamd injoignable, délai).
 */
export type ClamdLimitsStatus = 'verified' | 'unsafe' | 'unverified';

/** Limite éprouvée : taille (MaxFileSize, MaxScanSize), récursion (MaxRecursion), fichiers (MaxFiles). */
export type ClamdLimitsProbe = 'size' | 'depth' | 'files';

export interface ClamdLimitsResult {
  readonly status: ClamdLimitsStatus;
  /** Taille de la sonde de taille qui a donné le résultat : la preuve ne vaut que jusque-là. */
  readonly probedBytes: number;
  /** Sonde qui a donné le résultat (la dernière passée si tout est vérifié). */
  readonly probe?: ClamdLimitsProbe;
  /** Code d'erreur stable de l'échec, pour le journal. */
  readonly code?: string;
}

export interface ClamdProbeOptions {
  /** scanners.clamav.max_stream_bytes : taille de départ de la sonde de taille. */
  readonly maxStreamBytes: number;
  /** limits.maxInstalledFiles : la sonde du nombre de fichiers en envoie un de plus. */
  readonly maxFiles: number;
}

export interface ClamavHealthOptions extends ClamdProbeOptions {
  /** scanners.clamav.max_signature_age : au-delà, état dégradé. */
  readonly maxSignatureAgeMs: number;
  /** scanners.clamav.canary_interval : relecture de la version des signatures, nouvel essai de la sonde. */
  readonly checkIntervalMs: number;
}

export interface ClamavHealthState {
  readonly limits: ClamdLimitsStatus;
  /** Signatures plus vieilles que max_signature_age, ou version illisible. */
  readonly signaturesStale: boolean;
}

/** Ce que l'antivirus du pipeline lit de la surveillance : la taille prouvée, et l'invalidation. */
export interface ClamdLimitsGate {
  /** Taille de flux jusqu'à laquelle la sonde a prouvé les limites ; 0 tant qu'elle n'a pas réussi. */
  verifiedStreamBytes(): number;
  /** clamd injoignable (redémarré, peut-être reconfiguré) : la preuve ne vaut plus, nouvelle sonde. */
  invalidate(): void;
}
