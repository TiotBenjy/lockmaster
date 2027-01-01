// Types du contenu RPM présenté au signataire (signing-input.ts).

import type { PayloadDigests } from './payload-digests.types.js';

/** Ce qu'une signature d'en-tête autoriserait : identité du paquet et paquets qu'il remplace. */
export interface RpmHeaderClaims {
  readonly name: string;
  /** `[epoch:]version-release`. */
  readonly version: string;
  readonly arch: string;
  /** Noms visés par `Obsoletes`, versionnés ou non. */
  readonly obsoletes: readonly string[];
  /** Empreintes de payload inscrites dans l'en-tête, `sha256` toujours présente ; non comparées au payload. */
  readonly payloadDigests: PayloadDigests;
}
