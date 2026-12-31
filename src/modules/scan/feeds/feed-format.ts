import { LockmasterError } from '#domain/errors.js';

// Éléments communs aux formats des flux KEV et EPSS.

/** Identifiant CVE, motif du schéma KEV de la CISA. */
export const CVE_ID = /^CVE-[0-9]{4}-[0-9]{4,19}$/;

export function feedInvalid(message: string, cause?: unknown): LockmasterError {
  return new LockmasterError('FEED_INVALID', message, { cause });
}

const utf8 = new TextDecoder('utf-8', { fatal: true });

/** Texte UTF-8 strict ; une séquence invalide est un format invalide. */
export function decodeUtf8(bytes: Uint8Array): string {
  try {
    return utf8.decode(bytes);
  } catch (error) {
    throw feedInvalid('flux : UTF-8 invalide', error);
  }
}
