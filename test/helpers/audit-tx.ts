import type { AuditRecorder } from '../../src/audit/types.js';
import type { Db } from '../../src/db/connection.js';
import { type Tx, tx } from '../../src/db/tx.js';
import { LockmasterError } from '../../src/domain/errors.js';
import type { MemoryAudit } from '../fakes/audit.js';

/**
 * Transaction commune à une base SQLite de test (signing_key...) et à l'audit en mémoire, en attendant
 * l'implémentation SQLite de l'audit : si le rappel lève, les deux sont annulés. Le `Tx` rendu est celui de
 * SQLite ; `recorder` écrit dans l'audit en mémoire au sein de la transaction en cours.
 */
export function sqliteWithMemoryAudit(db: Db, audit: MemoryAudit) {
  let current: Tx | null = null;
  const transaction = <T>(fn: (t: Tx) => T): T =>
    tx(db, (t) =>
      audit.transaction((memory) => {
        current = memory;
        try {
          return fn(t);
        } finally {
          current = null;
        }
      }),
    );
  const recorder: AuditRecorder = {
    record(_t, event) {
      if (current === null) throw new LockmasterError('AUDIT_NO_TX', 'audit : aucune transaction ouverte');
      return audit.record(current, event);
    },
  };
  return { transaction, recorder };
}
