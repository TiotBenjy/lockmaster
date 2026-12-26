import type { Db } from '../db/connection.js';
import { activeAuditKey } from '../db/repos/signing-keys.js';
import { tx } from '../db/tx.js';
import type { CheckpointPolicy } from '../domain/audit.js';
import { LockmasterError } from '../domain/errors.js';
import type { Clock } from '../domain/ports.js';
import type { Logger } from '../log.js';
import type { SignerClient } from '../signer-client/client.js';
import { type CheckpointDeps, checkpointIfDue } from './checkpoint.js';
import { CheckpointTimer } from './checkpoint-timer.js';
import { SignerCheckpointSigner } from './signer-checkpoint.js';
import { SqliteAuditLog } from './sqlite-audit-log.js';

// Points de contrôle périodiques de `lockmaster serve` (SEC-21, décision du porteur du 2026-12-19) : un
// point dès 1000 entrées non couvertes ou 1 h après le précédent, signé par le signataire avec la clé
// d'audit active. La politique n'est pas réglable (hors de portée de PATCH /settings, SEC-21). Le minuteur
// vérifie toutes les minutes si un point est dû ; chaque point créé est journalisé avec son hachage.

export const CHECKPOINT_POLICY: CheckpointPolicy = { everyEvents: 1000, everyMs: 60 * 60 * 1000 };
const CHECK_INTERVAL_MS = 60 * 1000;

export interface CheckpointScheduleInput {
  db: Db;
  signer: Pick<SignerClient, 'signAuditCheckpoint'>;
  clock: Clock;
  logger: Logger;
}

export function scheduleCheckpoints(input: CheckpointScheduleInput): CheckpointTimer {
  const { db, logger } = input;
  const log = new SqliteAuditLog(db);
  const deps: CheckpointDeps = {
    reader: log,
    writer: log,
    recorder: log,
    signer: new SignerCheckpointSigner({ client: input.signer, auditKeyId: () => activeAuditKey(db)?.id ?? null }),
    transaction: (fn) => tx(db, fn),
    clock: input.clock,
    auditKey: () => activeAuditKey(db),
    logger,
  };
  return new CheckpointTimer({
    run: () => checkpointIfDue(deps, CHECKPOINT_POLICY),
    intervalMs: CHECK_INTERVAL_MS,
    // Un échec de signature est déjà journalisé (audit.checkpoint.failed) ; le passage suivant réessaie.
    onError: (error) => {
      const code = error instanceof LockmasterError ? error.code : 'UNEXPECTED';
      logger.warn({ event: 'audit.checkpoint.retry_later', code });
    },
  });
}
