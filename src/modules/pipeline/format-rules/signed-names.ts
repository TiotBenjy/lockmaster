import { LockmasterError } from '#domain/errors.js';
import { compileNamePatterns } from '#domain/name-patterns.js';
import { MAX_SIGNED_NAME_LENGTH } from '#domain/signing-key.js';

/**
 * Même contrôle que le signataire (`requireAllowedNames`, src/signer/checks.ts). Les motifs du dépôt sont ceux liés
 * à sa clé : les deux sont écrits à sa création et ne changent plus.
 */
export function assertSignedNames(names: readonly string[], allowedNames: readonly string[]): void {
  const isAllowed = compileNamePatterns(allowedNames);
  if (names.every((name) => name.length <= MAX_SIGNED_NAME_LENGTH && isAllowed(name))) return;
  throw new LockmasterError('PKG_CLAIM_NOT_ALLOWED', 'nom revendiqué par le paquet mais non possédé par le dépôt');
}
