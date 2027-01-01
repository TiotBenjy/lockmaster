import type { RpmVersionOperator } from '#domain/package-index.types.js';

/** Relation lue dans l'en-tête, version non découpée, avec tous ses drapeaux RPMSENSE. */
export interface RawRelation {
  readonly relation: {
    readonly name: string;
    readonly operator?: RpmVersionOperator;
    readonly version?: string;
  };
  readonly flags: number;
}
