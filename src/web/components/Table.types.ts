import type { ComponentChildren } from 'preact';
import type { InternalPath } from '#domain/internal-path.types.js';

export interface ColumnSort {
  /** URL de la même liste avec le tri suivant (tri fait par le serveur, URL partageable). */
  readonly href: InternalPath;
  readonly direction: 'ascending' | 'descending' | 'none';
}

export interface Column<Row> {
  readonly key: string;
  readonly header: string;
  /** Alignée à droite. */
  readonly isNumeric?: boolean;
  readonly sort?: ColumnSort;
  readonly cell: (row: Row) => ComponentChildren;
}
