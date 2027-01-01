/** Lots d'une longue liste : SQLite limite le nombre de variables d'une requête (32 766). */
export function* batches<T>(rows: readonly T[], size: number): Generator<T[]> {
  for (let start = 0; start < rows.length; start += size) yield rows.slice(start, start + size);
}
