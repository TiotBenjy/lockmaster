import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SignerCheckpointSigner } from '../../../src/audit/signer-checkpoint.js';
import { encodeFrame } from '../../../src/domain/signer-protocol.js';
import { createSignerClient, type SignerClient } from '../../../src/signer-client/client.js';
import { describeCheckpointSignerContract } from '../../contracts/checkpoint-signer.contract.js';
import { startTestSigner, type TestSigner } from '../../helpers/test-signer.js';

// Points de contrôle signés par le vrai signataire (socket Unix, ADR-0009) : l'implémentation passe la suite
// de conformité, et refuse (fail closed) une réponse dont le contenu n'est pas le point de contrôle demandé.
// Un signataire neuf par test : il refuse un numéro de point de contrôle qui recule (SEC-21), les tests
// restent ainsi indépendants de leur ordre.

const NOW = new Date('2026-11-22T10:00:00Z');
const clock = { now: () => NOW };

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

async function signerWithAuditKey(): Promise<{ running: TestSigner; auditKey: { id: string; publicKey: string } }> {
  const running = await startTestSigner(clock);
  cleanups.push(() => running.stop());
  const { key } = await running.client.generateKey({ purpose: 'audit' });
  return { running, auditKey: { id: key.id, publicKey: key.publicKey } };
}

describeCheckpointSignerContract(async () => {
  const { running, auditKey } = await signerWithAuditKey();
  return {
    signer: new SignerCheckpointSigner({ client: running.client, auditKeyId: () => auditKey.id }),
    auditKey,
    now: NOW.getTime(),
  };
});

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

const checkpoint = { seq: 1, hash: 'c'.repeat(64), at: NOW.getTime() };

describe('SignerCheckpointSigner', () => {
  it("sans clé d'audit active : AUDIT_KEY_MISSING, sans rien demander au signataire", async () => {
    let calls = 0;
    const client = {
      signAuditCheckpoint: async () => {
        calls += 1;
        return { payload: '', signature: '' };
      },
    };
    const signer = new SignerCheckpointSigner({ client, auditKeyId: () => null });
    expect(await codeOf(() => signer.sign(checkpoint))).toBe('AUDIT_KEY_MISSING');
    expect(calls).toBe(0);
  });

  it('contenu signé différent du point de contrôle demandé : AUDIT_CHECKPOINT_SIGNATURE_INVALID', async () => {
    const { running, auditKey } = await signerWithAuditKey();
    const client: Pick<SignerClient, 'signAuditCheckpoint'> = {
      signAuditCheckpoint: (keyId, fields) =>
        running.client.signAuditCheckpoint(keyId, { ...fields, seq: fields.seq + 1 }),
    };
    const signer = new SignerCheckpointSigner({ client, auditKeyId: () => auditKey.id });
    expect(await codeOf(() => signer.sign(checkpoint))).toBe('AUDIT_CHECKPOINT_SIGNATURE_INVALID');
  });

  it("refus du signataire (clé qui n'est pas une clé d'audit) : AUDIT_CHECKPOINT_SIGN_FAILED, code du signataire en cause", async () => {
    const { running } = await signerWithAuditKey();
    const { key } = await running.client.generateKey({
      purpose: 'repo',
      kind: 'openpgp',
      identity: { repoName: 'debian-12', repoFormat: 'deb', originLabel: 'lockmaster-debian-12', allowedNames: ['*'] },
    });
    const signer = new SignerCheckpointSigner({ client: running.client, auditKeyId: () => key.id });
    expect(await failure(() => signer.sign(checkpoint))).toEqual({
      code: 'AUDIT_CHECKPOINT_SIGN_FAILED',
      cause: 'SIGNER_KEY_PURPOSE',
    });
  });

  it("refus d'un numéro qui recule par le signataire : AUDIT_CHECKPOINT_SIGN_FAILED, code du signataire en cause", async () => {
    const { running, auditKey } = await signerWithAuditKey();
    const signer = new SignerCheckpointSigner({ client: running.client, auditKeyId: () => auditKey.id });
    await signer.sign({ ...checkpoint, seq: 5 });
    expect(await failure(() => signer.sign({ ...checkpoint, seq: 4 }))).toEqual({
      code: 'AUDIT_CHECKPOINT_SIGN_FAILED',
      cause: 'SIGNER_CHECK_SEQUENCE',
    });
  });

  it("code d'erreur AUDIT_* renvoyé par le socket : jamais transmis tel quel, toujours enveloppé", async () => {
    const socket = await refusingSocket({ code: 'AUDIT_KEY_MISSING', message: 'imitation' });
    const client = createSignerClient({ socketPath: socket, timeoutMs: 5000 });
    const signer = new SignerCheckpointSigner({ client, auditKeyId: () => 'K1' });
    expect(await failure(() => signer.sign(checkpoint))).toEqual({
      code: 'AUDIT_CHECKPOINT_SIGN_FAILED',
      cause: 'AUDIT_KEY_MISSING',
    });
  });
});

async function failure(action: () => Promise<unknown>): Promise<{ code: string; cause?: string } | 'aucune erreur'> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    const { code, cause } = error as { code: string; cause?: { code?: string } };
    return cause?.code === undefined ? { code } : { code, cause: cause.code };
  }
}

/** Faux socket de signataire qui répond à toute demande par le refus `error`. */
async function refusingSocket(error: { code: string; message: string }): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'lockmaster-audit-'));
  const path = join(dir, 'sign.sock');
  const server: Server = createServer((socket) => {
    socket.on('error', () => socket.destroy());
    socket.once('data', () => socket.end(encodeFrame({ ok: false, error })));
  });
  await new Promise<void>((resolve) => server.listen(path, resolve));
  cleanups.push(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });
  return path;
}
