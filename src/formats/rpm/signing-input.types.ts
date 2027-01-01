// Types du contenu RPM présenté au signataire (signing-input.ts).

/** Ce qu'une signature d'en-tête autoriserait : identité du paquet et paquets qu'il remplace. */
export interface RpmHeaderClaims {
  readonly name: string;
  /** `[epoch:]version-release`. */
  readonly version: string;
  readonly arch: string;
  /** Noms visés par `Obsoletes`, versionnés ou non. */
  readonly obsoletes: readonly string[];
}
