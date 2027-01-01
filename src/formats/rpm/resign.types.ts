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

/**
 * Inspection réduite à des données simples, pour traverser `postMessage` : l'inspection tourne dans un worker
 * d'analyse, car elle décompresse du contenu non fiable. N'autorise rien à elle seule.
 */
export interface RpmInspectionReport {
  readonly parsed: ParsedPackage;
  readonly header: Uint8Array;
  readonly headerSha256: string;
  /** Début de l'en-tête principal dans le fichier. */
  readonly headerStart: number;
  /** md5 de l'en-tête principal et du payload stocké. */
  readonly md5: string;
  /** Taille du payload décompressé. */
  readonly payloadSize: number;
}

/**
 * Vrai si `signature` (paquet OpenPGP binaire) est valide sur `header` pour la clé du dépôt ; faux ou une erreur
 * sinon. Construit par l'appelant avec la clé publique du dépôt : formats/ ne dépend pas de crypto/.
 */
export type RpmSignatureVerifier = (header: Uint8Array, signature: Uint8Array) => Promise<boolean>;

/** Ce que le paquet re-signé doit contenir, à prouver sur le fichier écrit. */
export interface ResignedRpmProof {
  readonly inspected: InspectedRpm;
  readonly signature: Uint8Array;
  readonly verifySignature: RpmSignatureVerifier;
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
