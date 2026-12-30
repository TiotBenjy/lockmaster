import { runTransaction } from '#system/sqlite-tx.js';
import type { Db } from './connection.js';

declare const inTransaction: unique symbol;

/**
 * Base dans une transaction ouverte par `tx`. Seul `tx` en fabrique un : une fonction qui exige un `Tx`
 * (l'audit, AuditRecorder.record) ne peut être appelée qu'au sein d'une transaction, ce qui tient
 * l'invariant 9 (audit dans la même transaction que le changement) par le compilateur. Le marquage
 * n'existe qu'au typage ; à l'exécution, un `Tx` est la connexion elle-même.
 */
export type Tx = Db & { readonly [inTransaction]: true };

/** Transaction synchrone de la base de l'application (docs/01 §4) ; voir src/infra/system/sqlite-tx.ts. */
export function tx<T>(db: Db, fn: (t: Tx) => T): T {
  // `bind` garde le prototype de `fn` : une fonction async reste reconnue et refusée avant d'être exécutée.
  return runTransaction(db, fn.bind(undefined, db as Tx));
}
