import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { ensureAuditKey } from '../../src/audit/audit-key.js';
import { type CheckpointDeps, createCheckpoint } from '../../src/audit/checkpoint.js';
import type { CheckpointSigner } from '../../src/audit/types.js';
import { verifyDetached } from '../../src/crypto/openpgp.js';
import { type Db, openDatabase } from '../../src/db/connection.js';
import { migrateDatabase } from '../../src/db/migrations.js';
import { activeAuditKey } from '../../src/db/repos/signing-keys.js';
import { checkpointPayload } from '../../src/domain/audit.js';
import { createLogger } from '../../src/log.js';
import { MemoryAudit } from '../fakes/audit.js';
import { FakeCheckpointSigner } from '../fakes/checkpoint-signer.js';
import { FakeClock } from '../fakes/clock.js';
import { sqliteWithMemoryAudit } from '../helpers/audit-tx.js';
import { LogCapture, testConfig } from '../helpers/deps.js';
import { keyBytes, secretLines } from '../helpers/private-key-leaks.js';
import { startTestSigner, type TestSigner } from '../helpers/test-signer.js';

// SEC-21 et SEC-06 (docs/11, ADR-0009) : un point de contrôle n'est écrit que si sa signature se vérifie
// avec la clé publique d'audit gardée par l'application ; une signature d'une autre clé, un contenu signé
// différent du point demandé ou une clé inattendue ne laissent aucune trace dans la chaîne. La clé d'audit
// est créée une seule fois, même après une initialisation interrompue, et son certificat de révocation
// n'est ni stocké ni journalisé.

const NOW = new Date('2026-11-22T10:00:00Z');

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

describe("SEC-21 : point de contrôle écrit seulement si sa signature se vérifie avec la clé d'audit", () => {
  let auditKey: FakeCheckpointSigner;
  let otherKey: FakeCheckpointSigner;
  beforeAll(async () => {
    [auditKey, otherKey] = await Promise.all([FakeCheckpointSigner.create(), FakeCheckpointSigner.create('OTHER')]);
  });

  let audit: MemoryAudit;
  let logs: LogCapture;
  beforeEach(() => {
    audit = new MemoryAudit([auditKey.keyId, otherKey.keyId]);
    logs = new LogCapture();
    audit.transaction((t) =>
      audit.record(t, {
        at: NOW.getTime(),
        actor: 'system',
        ip: null,
        action: 'system.init',
        target: null,
        details: {},
      }),
    );
  });

  const deps = (signer: CheckpointSigner): CheckpointDeps => ({
    reader: audit,
    writer: audit,
    recorder: audit,
    signer,
    transaction: (fn) => audit.transaction(fn),
    clock: new FakeClock(NOW),
    auditKey: () => ({ id: auditKey.keyId, publicKey: auditKey.publicKey }),
    logger: createLogger(testConfig().log, logs),
  });

  /** Rien de la tentative ne reste : ni point de contrôle, ni entrée audit.checkpoint. */
  const nothingWritten = () => {
    expect(audit.lastCheckpoint()).toBeNull();
    expect(audit.list({}, { afterSeq: 0, limit: 10 }).map((entry) => entry.action)).toEqual(['system.init']);
  };

  it("signature valide de la clé d'audit : point écrit, et sa signature se vérifie", async () => {
    const checkpoint = await createCheckpoint(deps(auditKey));
    if (checkpoint === null) throw new Error('point de contrôle attendu');
    const payload = new TextEncoder().encode(checkpointPayload(checkpoint));
    await verifyDetached(auditKey.publicKey, payload, checkpoint.signature, NOW);
  });

  it("signature faite par une autre clé, présentée sous l'identifiant de la clé d'audit : rien écrit", async () => {
    const forged: CheckpointSigner = {
      sign: async (fields) => ({ ...(await otherKey.sign(fields)), keyId: auditKey.keyId }),
    };
    expect(await codeOf(() => createCheckpoint(deps(forged)))).toBe('AUDIT_CHECKPOINT_SIGNATURE_INVALID');
    nothingWritten();
  });

  it('contenu signé différent du point demandé (signature valide de ce contenu) : rien écrit', async () => {
    const shifted: CheckpointSigner = { sign: (fields) => auditKey.sign({ ...fields, at: fields.at - 1 }) };
    expect(await codeOf(() => createCheckpoint(deps(shifted)))).toBe('AUDIT_CHECKPOINT_SIGNATURE_INVALID');
    nothingWritten();
  });

  it('identifiant de clé inattendu dans la réponse : rien écrit', async () => {
    expect(await codeOf(() => createCheckpoint(deps(otherKey)))).toBe('AUDIT_CHECKPOINT_SIGNATURE_INVALID');
    nothingWritten();
  });

  it('signature altérée : rien écrit', async () => {
    const altered: CheckpointSigner = {
      sign: async (fields) => {
        const signed = await auditKey.sign(fields);
        const other = await auditKey.sign({ ...fields, seq: fields.seq + 1 });
        return { ...signed, signature: other.signature };
      },
    };
    expect(await codeOf(() => createCheckpoint(deps(altered)))).toBe('AUDIT_CHECKPOINT_SIGNATURE_INVALID');
    nothingWritten();
  });
});

describe("SEC-06 et SEC-21 : clé d'audit unique, certificat de révocation jamais gardé", () => {
  const clock = { now: () => NOW };
  let db: Db;
  let running: TestSigner;
  let audit: MemoryAudit;
  let logs: LogCapture;
  beforeEach(async () => {
    db = openDatabase(':memory:', { create: true });
    migrateDatabase(db, NOW.getTime());
    running = await startTestSigner(clock);
    audit = new MemoryAudit();
    logs = new LogCapture();
  });
  afterEach(async () => {
    await running.stop();
    db.close();
  });

  const ensure = () =>
    ensureAuditKey({
      db,
      signer: running.client,
      clock,
      actor: 'cli:root',
      logger: createLogger(testConfig().log, logs),
      ...sqliteWithMemoryAudit(db, audit),
    });

  it("le certificat de révocation n'apparaît ni dans la base, ni dans l'audit, ni dans les journaux", async () => {
    const result = await ensure();
    if (result.outcome !== 'generated') throw new Error('génération attendue');
    const lines = secretLines(result.revocationCertificate);
    const certificate = keyBytes(result.revocationCertificate);
    // Le certificat porte des octets absents de la clé publique (sinon ce test ne prouverait rien).
    expect(lines.length).toBeGreaterThan(0);
    expect(keyBytes(result.key.publicKey).includes(certificate)).toBe(false);
    const stored = db.serialize();
    const texts = [
      stored.toString('latin1'),
      JSON.stringify(audit.list({}, { afterSeq: 0, limit: 100 })),
      logs.text(),
      running.logs.text(),
    ];
    for (const text of texts) for (const line of lines) expect(text.includes(line)).toBe(false);
    expect(stored.includes(certificate)).toBe(false);
  });

  it('relance après une génération interrompue : clé adoptée, pas doublée, certificat signalé perdu', async () => {
    const { key } = await running.client.generateKey({ purpose: 'audit' });
    const result = await ensure();
    expect(result.outcome).toBe('adopted');
    expect(result).not.toHaveProperty('revocationCertificate');
    // SEC-06 : le certificat rendu à la génération interrompue est perdu ; l'appelant doit le savoir.
    expect(result).toMatchObject({ revocationCertificateUnavailable: true });
    expect(activeAuditKey(db)?.id).toBe(key.id);
    expect((await running.client.listKeys()).filter((remote) => remote.purpose === 'audit')).toHaveLength(1);
    expect((await ensure()).outcome).toBe('existing');
  });
});
