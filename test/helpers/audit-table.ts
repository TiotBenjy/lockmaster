import type { AuditRecord, AuditRecorder } from '../../src/audit/types.js';
import type { Tx } from '../../src/db/tx.js';
import { AUDIT_GENESIS, auditHash, validateAuditEvent } from '../../src/domain/audit.js';

// Enregistreur d'audit de test qui écrit dans la table audit_event de la base même (règles de
// src/domain/audit.ts, triggers de chaînage des migrations) : il prouve qu'une entrée est annulée avec la
// transaction du changement audité. Provisoire : l'implémentation SQLite d'AuditRecorder
// (src/audit/, branche parallèle) le remplacera dans les tests qui l'utilisent.

interface HeadRow {
  seq: number;
  hash: string;
}

export function auditTableRecorder(): AuditRecorder {
  return {
    record(t: Tx, event): AuditRecord {
      const details = validateAuditEvent(event);
      const head = t.prepare('SELECT seq, hash FROM audit_event ORDER BY seq DESC LIMIT 1').get() as
        | HeadRow
        | undefined;
      const row = {
        seq: (head?.seq ?? 0) + 1,
        at: event.at,
        actor: event.actor,
        ip: event.ip,
        action: event.action,
        target: event.target,
        prevHash: head?.hash ?? AUDIT_GENESIS,
      };
      const hash = auditHash({ ...row, details });
      t.prepare(
        'INSERT INTO audit_event (seq, at, actor, ip, action, target, details, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).run(row.seq, row.at, row.actor, row.ip, row.action, row.target, details, row.prevHash, hash);
      return { ...row, details: JSON.parse(details) as Record<string, unknown>, hash };
    },
  };
}
