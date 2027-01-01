// Types de l'écriture d'un en-tête de signature RPM (signature-header.ts).

/** Empreintes (hexadécimal) et tailles écrites à côté de la signature. */
export interface SignatureHeaderFacts {
  readonly headerSha1: string;
  readonly headerSha256: string;
  /** md5 de l'en-tête principal et du payload stocké. */
  readonly md5: string;
  /** Taille de l'en-tête principal et du payload stocké. */
  readonly size: number;
  /** Taille du payload décompressé. */
  readonly payloadSize: number;
}
