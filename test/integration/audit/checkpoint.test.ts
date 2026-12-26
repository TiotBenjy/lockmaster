import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ensureAuditKey } from '../../../src/audit/audit-key.js';
import { type CheckpointDeps, createCheckpoint } from '../../../src/audit/checkpoint.js';
import { SignerCheckpointSigner } from '../../../src/audit/signer-checkpoint.js';
import { verifyDetached } from '../../../src/crypto/openpgp.js';
import { type Db, openDatabase } from '../../../src/db/connection.js';
import { migrateDatabase } from '../../../src/db/migrations.js';
import { activeAuditKey } from '../../../src/db/repos/signing-keys.js';
import { checkpointPayload } from '../../../src/domain/audit.js';
import { createLogger } from '../../../src/log.js';
import { MemoryAudit } from '../../fakes/audit.js';
import { sqliteWithMemoryAudit } from '../../helpers/audit-tx.js';
import { LogCapture, testConfig } from '../../helpers/deps.js';
import { startTestSigner, type TestSigner } from '../../helpers/test-signer.js';

// De bout en bout avec le vrai signataire : clé d'audit créée par ensureAuditKey, point de contrôle signé
// par le socket, vérifié avec la partie publique gardée dans signing_key, journalisé par le signataire.

const NOW = new Date('2026-11-22T10:00:00Z');
const clock = { now: () => NOW };

let db: Db;
let running: TestSigner;
let audit: MemoryAudit;
let logs: LogCapture;
beforeEach(async () => {
  db = openDatabase(':memory:', { create: true });
  migrateDatabase(db, NOW.getTime());
  running = await startTestSigner(clock);
  logs = new LogCapture();
  const logger = createLogger(testConfig().log, logs);
  const setup = sqliteWithMemoryAudit(db, new MemoryAudit());
  const { key } = await ensureAuditKey({ signer: running.client, clock, actor: 'cli:root', logger, ...setup });
  // L'audit en mémoire ne reconnaît que les clés d'audit connues à sa création.
  audit = new MemoryAudit([key.id]);
});
afterEach(async () => {
  await running.stop();
  db.close();
});

function deps(appClock = clock): CheckpointDeps {
  return {
    reader: audit,
    writer: audit,
    recorder: audit,
    signer: new SignerCheckpointSigner({ client: running.client, auditKeyId: () => activeAuditKey(db)?.id ?? null }),
    transaction: (fn) => audit.transaction(fn),
    clock: appClock,
    auditKey: () => activeAuditKey(db),
    logger: createLogger(testConfig().log, logs),
  };
}

const record = () =>
  audit.transaction((t) =>
    audit.record(t, { at: NOW.getTime(), actor: 'system', ip: null, action: 'system.init', target: null, details: {} }),
  );

describe('points de contrôle signés par le vrai signataire', () => {
  it("écrit un point vérifiable avec la clé d'audit gardée en base, journalisé par le signataire", async () => {
    const head = record();
    const checkpoint = await createCheckpoint(deps());
    const key = activeAuditKey(db);
    if (checkpoint === null || key === null) throw new Error('point de contrôle et clé attendus');
    expect(checkpoint).toMatchObject({ seq: head.seq, hash: head.hash, at: NOW.getTime(), keyId: key.id });
    const payload = new TextEncoder().encode(checkpointPayload(checkpoint));
    await verifyDetached(key.publicKey, payload, checkpoint.signature, NOW);
    const { entries } = await running.client.log({ afterSeq: 0, limit: 100 });
    expect(entries.some((entry) => entry.kind === 'audit-checkpoint' && entry.outcome === 'signed')).toBe(true);
    // Journalisé avec son hachage : journald l'exporte hors hôte, il sert d'ancre à `audit verify --anchor`.
    expect(logs.lines.find((line) => line['event'] === 'audit.checkpoint.created')).toMatchObject({
      seq: head.seq,
      hash: head.hash,
      keyId: key.id,
    });
  });

  it('journal réglé en warn : la ligne audit.checkpoint.created (ancre) est quand même écrite', async () => {
    const head = record();
    const quiet = new LogCapture();
    const warnOnly = createLogger({ ...testConfig().log, level: 'warn' }, quiet);
    await createCheckpoint({ ...deps(), logger: warnOnly });
    expect(quiet.lines.find((line) => line['event'] === 'audit.checkpoint.created')).toMatchObject({
      seq: head.seq,
      hash: head.hash,
    });
  });

  it("refus du signataire (clé d'audit qu'il ne connaît pas) : AUDIT_CHECKPOINT_SIGN_FAILED journalisé, rien écrit", async () => {
    record();
    await running.stop();
    running = await startTestSigner(clock);
    // Nouveau signataire : la clé d'audit gardée en base lui est inconnue, il refuse de signer.
    let code = 'aucune erreur';
    try {
      await createCheckpoint(deps());
    } catch (error) {
      code = (error as { code: string }).code;
    }
    expect(code).toBe('AUDIT_CHECKPOINT_SIGN_FAILED');
    expect(audit.lastCheckpoint()).toBeNull();
    expect(logs.lines.find((line) => line['event'] === 'audit.checkpoint.failed')).toMatchObject({
      code: 'AUDIT_CHECKPOINT_SIGN_FAILED',
      cause: 'KEY_NOT_FOUND',
    });
  });

  it("horloge de l'application hors de la fenêtre du signataire : refus SIGNER_CHECK_DATE journalisé, rien écrit", async () => {
    record();
    const ahead = { now: () => new Date(NOW.getTime() + 2 * 3_600_000) };
    await expect(createCheckpoint(deps(ahead))).rejects.toMatchObject({ code: 'AUDIT_CHECKPOINT_SIGN_FAILED' });
    expect(audit.lastCheckpoint()).toBeNull();
    expect(logs.lines.find((line) => line['event'] === 'audit.checkpoint.failed')).toMatchObject({
      cause: 'SIGNER_CHECK_DATE',
    });
  });
});
