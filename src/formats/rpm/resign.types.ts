// Types du remplacement de la signature d'un RPM (resign.ts).

import type { ParsedPackage } from '#domain/package.js';

declare const inspected: unique symbol;

/**
 * Paquet lu en entier, empreintes du payload vérifiées. Seul `inspectRpm` en rend un : un objet fabriqué est
 * refusé à la compilation par la marque, et à l'exécution par `replaceRpmSignature`.
 */
export interface InspectedRpm {
  readonly [inspected]: true;
  readonly parsed: ParsedPackage;
  /** En-tête principal, magie comprise : les octets à présenter au signataire (`rpm-header`). */
  readonly header: Uint8Array;
}

/** Paquet re-signé : `head`, puis les octets du paquet d'origine de `copyFrom` à sa fin. */
export interface ResignedRpm {
  /** Lead et en-tête de signature neufs. */
  readonly head: Uint8Array;
  /** Début de l'en-tête principal dans le paquet d'origine. */
  readonly copyFrom: number;
  /** Taille totale du paquet re-signé. */
  readonly size: number;
}
