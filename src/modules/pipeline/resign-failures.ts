import type { ResignatureRecord } from '#db/repos/resignature.types.js';
import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';

// Tri des échecs d'une re-signature (docs/04 §2.5). Un échec définitif mène le paquet en `error`, dont rien ne le sort
// aujourd'hui : il est réservé à ce que le paquet ou son contenu cause, listé ici. Tout le reste est une panne, même
// inconnue : le paquet attend hors du canal et le job est rejoué.

/** Refus et écarts dus au paquet, ou contenu altéré. */
const PACKAGE_FAULTS: ReadonlySet<string> = new Set([
  'SIGNER_CHECK_NAME',
  'SIGNER_CHECK_FORMAT',
  'SIGNER_CONTENT_TOO_LARGE',
  'OPENPGP_SIGNATURE_INVALID',
  'BLOB_CORRUPT',
  'RESIGN_PACKAGE_MISMATCH',
  'RESIGN_METADATA_CHANGED',
]);

/**
 * Le worker ou l'antivirus n'a pas pu analyser le contenu : machine chargée ou limite mal réglée, ou paquet en cause à
 * chaque fois. Définitif seulement après dix de ces échecs de suite, quel que soit leur code, que le délai croissant
 * de la file étale sur plus d'une heure.
 */
const ANALYSIS_FAULTS: ReadonlySet<string> = new Set([
  'ANALYSIS_TIMEOUT',
  'ANALYSIS_CRASHED',
  'ANALYSIS_FAILED',
  'ANALYSIS_PROTOCOL',
  'CLAMAV_STREAM_TOO_LARGE',
  'CLAMAV_LIMITS_EXCEEDED',
]);
export const MAX_ANALYSIS_FAILURES = 10;

const MAX_CODE_LENGTH = 64;

export function resignErrorCode(error: unknown): string {
  if (error instanceof LockmasterError) return error.code.slice(0, MAX_CODE_LENGTH);
  return 'RESIGN_FAILED';
}

/** Échecs de suite de même nature, celui-ci compris : même code, ou deux échecs d'analyse. */
export function countFailures(previous: Pick<ResignatureRecord, 'lastError' | 'failures'>, code: string): number {
  const { lastError, failures } = previous;
  if (lastError === null) return 1;
  const isSameKind = lastError === code || (ANALYSIS_FAULTS.has(lastError) && ANALYSIS_FAULTS.has(code));
  return isSameKind ? failures + 1 : 1;
}

/** `failures` : résultat de `countFailures`. */
export function isFinalResignFailure(error: unknown, failures: number): boolean {
  if (error instanceof FormatError) return error.code !== 'FORMAT_ABORTED';
  if (!(error instanceof LockmasterError)) return false;
  if (ANALYSIS_FAULTS.has(error.code)) return failures >= MAX_ANALYSIS_FAILURES;
  return PACKAGE_FAULTS.has(error.code);
}
