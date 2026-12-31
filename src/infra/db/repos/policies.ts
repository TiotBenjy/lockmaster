import type { Db } from '../connection.js';
import { first, qb } from '../query.js';

// Documents de politique (docs/05 policy). Le document est rendu brut : l'appelant le valide toujours par
// `parsePolicy` (src/domain/policy-schema.ts) avant de s'en servir.

/** Document JSON brut de la politique de ce nom, ou undefined. */
export function findPolicyDocument(db: Db, name: string): string | undefined {
  return first(db, qb.selectFrom('policy').select('document').where('name', '=', name))?.document;
}
