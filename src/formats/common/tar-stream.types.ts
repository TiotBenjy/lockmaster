import type { PaxPolicy, ResolvedTarHeader } from './tar-header.types.js';

export interface TarStreamOptions {
  readonly maxEntries: number;
  readonly maxExtendedHeaderBytes: number;
  readonly pax: PaxPolicy;
  /** Exige le bloc nul de fin ; faux : une fin de flux à la limite d'une entrée est admise. */
  readonly requireEndMarker: boolean;
  readonly onEntry: (entry: ResolvedTarHeader) => void;
}
