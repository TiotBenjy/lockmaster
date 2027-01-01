import type { VNode } from 'preact';
import type { IconName } from '../icons/list.types.js';
import { Icon } from './Icon.js';
import type { Column, ColumnSort } from './Table.types.js';

interface TableProps<Row> {
  /** Nom de la région défilante, lu par les lecteurs d'écran. */
  readonly label: string;
  readonly columns: readonly Column<Row>[];
  readonly rows: readonly Row[];
  readonly rowKey: (row: Row) => string;
  /** Affiché à la place du tableau quand il n'y a aucune ligne. */
  readonly empty: VNode;
}

const SORT_ICONS: Readonly<Record<ColumnSort['direction'], IconName>> = {
  ascending: 'caret-up',
  descending: 'caret-down',
  none: 'caret-up-down',
};

function HeaderCell<Row>({ column }: { readonly column: Column<Row> }) {
  const { header, sort, isNumeric } = column;
  const numericClass = isNumeric === true ? 'numeric' : undefined;
  if (sort === undefined) {
    return (
      <th scope="col" class={numericClass}>
        {header}
      </th>
    );
  }
  return (
    <th scope="col" class={numericClass} aria-sort={sort.direction}>
      <a class="sort-link" href={sort.href}>
        {header}
        <Icon name={SORT_ICONS[sort.direction]} />
      </a>
    </th>
  );
}

export function Table<Row>({ label, columns, rows, rowKey, empty }: TableProps<Row>) {
  if (rows.length === 0) return empty;
  return (
    // Un tableau large défile dans cette région, que le clavier doit pouvoir atteindre (docs/12 §5).
    <section class="table-region" aria-label={label} tabindex={0}>
      <table class="table">
        <thead>
          <tr>
            {columns.map((column) => (
              <HeaderCell key={column.key} column={column} />
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)}>
              {columns.map((column) => (
                <td key={column.key} class={column.isNumeric === true ? 'numeric' : undefined}>
                  {column.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
