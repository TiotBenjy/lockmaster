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
 * Le worker n'a pas rendu de résultat : machine chargée, ou paquet qui l'épuise à chaque fois. Définitif seulement
 * après dix échecs identiques de suite, que le délai croissant de la file étale sur plus d'une heure.
 */
const ANALYSIS_FAULTS: ReadonlySet<string> = new Set([
  'ANALYSIS_TIMEOUT',
  'ANALYSIS_CRASHED',
  'ANALYSIS_FAILED',
  'ANALYSIS_PROTOCOL',
]);
export const MAX_ANALYSIS_FAILURES = 10;

const MAX_CODE_LENGTH = 64;

export function resignErrorCode(error: unknown): string {
  if (error instanceof LockmasterError) return error.code.slice(0, MAX_CODE_LENGTH);
  return 'RESIGN_FAILED';
}

/** `failures` : échecs de suite avec ce code, celui-ci compris. */
export function isFinalResignFailure(error: unknown, failures: number): boolean {
  if (error instanceof FormatError) return error.code !== 'FORMAT_ABORTED';
  if (!(error instanceof LockmasterError)) return false;
  if (ANALYSIS_FAULTS.has(error.code)) return failures >= MAX_ANALYSIS_FAILURES;
  return PACKAGE_FAULTS.has(error.code);
}
