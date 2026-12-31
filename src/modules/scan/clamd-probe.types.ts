// Types de la sonde des limites de clamd et de la surveillance de clamav. Le code est dans clamd-probe.ts et
// clamav-health.ts.

/**
 * - `verified` : tout flux admis par clamd est analysé en entier ou signalé (Heuristics.Limits) ;
 * - `unsafe` : clamd répondrait « OK » sur un contenu non analysé, ou refuse presque tout ;
 * - `unverified` : sonde pas encore faite ou en échec (clamd injoignable, délai).
 */
export type ClamdLimitsStatus = 'verified' | 'unsafe' | 'unverified';

export interface ClamdLimitsResult {
  readonly status: ClamdLimitsStatus;
  /** Taille du flux de sonde qui a donné le résultat. */
  readonly probedBytes: number;
  /** Code d'erreur stable de l'échec, pour le journal. */
  readonly code?: string;
}

export interface ClamavHealthOptions {
  /** scanners.clamav.max_stream_bytes : taille de départ de la sonde. */
  readonly maxStreamBytes: number;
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
