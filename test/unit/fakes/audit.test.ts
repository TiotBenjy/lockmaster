import { CONTRACT_AUDIT_KEY_ID, describeAuditRecorderContract } from '../../contracts/audit-recorder.contract.js';
import { MemoryAudit } from '../../fakes/audit.js';

describeAuditRecorderContract(() => {
  const audit = new MemoryAudit([CONTRACT_AUDIT_KEY_ID]);
  return { recorder: audit, reader: audit, checkpoints: audit, transaction: audit.transaction.bind(audit) };
});
