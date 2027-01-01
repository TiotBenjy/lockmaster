import type { ComponentChildren } from 'preact';

export interface ColumnSort {
  /** URL de la même liste avec le tri suivant (tri fait par le serveur, URL partageable). */
  readonly href: string;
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
