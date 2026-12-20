import { describe, expect, it } from 'vitest';
import type { CheckpointSigner } from '../../src/audit/types.js';
import { verifyDetached } from '../../src/crypto/openpgp.js';
import { checkpointPayload } from '../../src/domain/audit.js';

/** Ce que fournit la fabrique : le signataire de points de contrôle et la clé d'audit qu'il doit utiliser. */
export interface CheckpointSignerHarness {
  signer: CheckpointSigner;
  auditKey: { id: string; publicKey: string };
  /** Instant courant (ms) des deux côtés : `at` des points de contrôle demandés, date de vérification. */
  now: number;
}

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const bytes = (text: string) => new TextEncoder().encode(text);

async function codeOf(action: () => Promise<unknown>): Promise<string> {
  try {
    await action();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
}

/** Suite de conformité de CheckpointSigner (SEC-21) : implémentation par le socket du signataire et faux. */
export function describeCheckpointSignerContract(make: () => Promise<CheckpointSignerHarness>): void {
  describe('contrat CheckpointSigner', () => {
    it("signe exactement le JSON canonique de {seq, hash, at} avec la clé d'audit attendue", async () => {
      const { signer, auditKey, now } = await make();
      const checkpoint = { seq: 1, hash: HASH_A, at: now };
      const signed = await signer.sign(checkpoint);
      expect(signed.keyId).toBe(auditKey.id);
      expect(signed.payload).toBe(checkpointPayload(checkpoint));
      await verifyDetached(auditKey.publicKey, bytes(signed.payload), signed.signature, new Date(now));
    });

    it('la signature ne vaut pour aucun autre point de contrôle', async () => {
      const { signer, auditKey, now } = await make();
      const signed = await signer.sign({ seq: 2, hash: HASH_A, at: now });
      for (const other of [
        { seq: 3, hash: HASH_A, at: now },
        { seq: 2, hash: HASH_B, at: now },
        { seq: 2, hash: HASH_A, at: now + 1 },
      ]) {
        const verify = () =>
          verifyDetached(auditKey.publicKey, bytes(checkpointPayload(other)), signed.signature, new Date(now));
        expect(await codeOf(verify)).toBe('OPENPGP_SIGNATURE_INVALID');
      }
    });

    it('signe des points de contrôle successifs, chacun pour lui-même', async () => {
      const { signer, auditKey, now } = await make();
      const first = await signer.sign({ seq: 4, hash: HASH_A, at: now });
      const second = await signer.sign({ seq: 9, hash: HASH_B, at: now });
      expect(first.payload).not.toBe(second.payload);
      await verifyDetached(auditKey.publicKey, bytes(second.payload), second.signature, new Date(now));
    });

    it.each([
      { seq: 0, hash: HASH_A },
      { seq: 1.5, hash: HASH_A },
      { seq: 1, hash: 'abc' },
      { seq: 1, hash: HASH_A.toUpperCase() },
    ])('refuse un point de contrôle mal formé %o (AUDIT_CHECKPOINT_INVALID)', async (fields) => {
      const { signer, now } = await make();
      expect(await codeOf(() => signer.sign({ ...fields, at: now }))).toBe('AUDIT_CHECKPOINT_INVALID');
    });
  });
}
