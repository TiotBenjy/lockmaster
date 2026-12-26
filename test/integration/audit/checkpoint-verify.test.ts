import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ensureAuditKey } from '../../../src/audit/audit-key.js';
import { createCheckpoint } from '../../../src/audit/checkpoint.js';
import { OpenPgpCheckpointVerifier } from '../../../src/audit/checkpoint-verifier.js';
import { SignerCheckpointSigner } from '../../../src/audit/signer-checkpoint.js';
import { SqliteAuditLog } from '../../../src/audit/sqlite-audit-log.js';
import { verifyAudit } from '../../../src/audit/verify.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { activeAuditKey } from '../../../src/db/repos/signing-keys.js';
import { tx } from '../../../src/db/tx.js';
import { createLogger } from '../../../src/log.js';
import { LogCapture, testConfig } from '../../helpers/deps.js';
import { startTestSigner, type TestSigner } from '../../helpers/test-signer.js';

// Les deux moitiés de l'audit ensemble, sur la vraie base : clé d'audit créée par ensureAuditKey, entrées
// et points de contrôle écrits par SqliteAuditLog, points signés par le vrai signataire ; verifyAudit les
// accepte avec l'empreinte épinglée obtenue du signataire, et refuse toute autre empreinte.

const NOW = new Date('2026-11-22T10:00:00Z');
const clock = { now: () => NOW };

let db: Db;
let running: TestSigner;
let log: SqliteAuditLog;
const logger = createLogger(testConfig().log, new LogCapture());

beforeEach(async () => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
  running = await startTestSigner(clock);
  log = new SqliteAuditLog(db);
  const transaction = <T>(fn: Parameters<typeof tx<T>>[1]) => tx(db, fn);
  await ensureAuditKey({ db, signer: running.client, recorder: log, transaction, clock, actor: 'cli:root', logger });
});
afterEach(async () => {
  await running.stop();
  db.close();
});

function record(count: number): void {
  for (let index = 0; index < count; index++) {
    tx(db, (t) =>
      log.record(t, { at: NOW.getTime(), actor: 'system', ip: null, action: 'test.event', target: null, details: {} }),
    );
  }
}

const checkpoint = () =>
  createCheckpoint({
    reader: log,
    writer: log,
    recorder: log,
    signer: new SignerCheckpointSigner({ client: running.client, auditKeyId: () => activeAuditKey(db)?.id ?? null }),
    transaction: (fn) => tx(db, fn),
    clock,
    auditKey: () => activeAuditKey(db),
    logger,
  });

describe('points de contrôle écrits puis vérifiés', () => {
  it("verifyAudit accepte les points signés par le signataire, avec l'empreinte épinglée", async () => {
    record(3);
    expect(await checkpoint()).not.toBeNull();
    record(2);
    expect(await checkpoint()).not.toBeNull();
    const [auditKey] = (await running.client.listKeys()).filter((key) => key.purpose === 'audit');
    if (auditKey === undefined) throw new Error("clé d'audit attendue");
    const head = log.head();
    if (head === null) throw new Error('tête attendue');
    const result = await verifyAudit(db, {
      verifier: new OpenPgpCheckpointVerifier(),
      trustedFingerprints: [auditKey.fingerprint],
      anchor: head,
    });
    expect(result).toMatchObject({ ok: true, checkpoints: 2, anchored: true, keysPinned: true });
    expect(
      await verifyAudit(db, { verifier: new OpenPgpCheckpointVerifier(), trustedFingerprints: ['e'.repeat(40)] }),
    ).toMatchObject({ ok: false, code: 'CHECKPOINT_SIGNATURE' });
  });
});
