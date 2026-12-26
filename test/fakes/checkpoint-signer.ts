import type { CheckpointSigner } from '../../src/audit/types.js';
import { detachSign, generateOpenPgpKey } from '../../src/crypto/openpgp.js';
import { type CheckpointFields, checkpointPayload } from '../../src/domain/audit.js';

/**
 * Signataire de points de contrôle en mémoire, avec une vraie clé OpenPGP Ed25519 de test : les
 * vérifications de signature faites par l'appelant restent réelles. La signature est datée de `at`.
 * Passe la suite test/contracts/checkpoint-signer.contract.ts.
 */
export class FakeCheckpointSigner implements CheckpointSigner {
  readonly keyId: string;
  readonly publicKey: string;
  readonly fingerprint: string;
  /** Points de contrôle reçus, dans l'ordre. */
  readonly requests: CheckpointFields[] = [];
  readonly #privateKey: string;

  private constructor(keyId: string, key: { privateKey: string; publicKey: string; fingerprint: string }) {
    this.keyId = keyId;
    this.publicKey = key.publicKey;
    this.fingerprint = key.fingerprint;
    this.#privateKey = key.privateKey;
  }

  /** Clé créée le 1er janvier 2026, valide dix ans. */
  static async create(keyId = '01JAUDITFAKE00000000000000'): Promise<FakeCheckpointSigner> {
    const key = await generateOpenPgpKey({
      name: 'Lockmaster audit (test)',
      type: 'ed25519',
      date: new Date('2026-01-01T00:00:00Z'),
      validityDays: 3650,
    });
    return new FakeCheckpointSigner(keyId, key);
  }

  async sign(checkpoint: CheckpointFields): Promise<{ keyId: string; payload: string; signature: string }> {
    const payload = checkpointPayload(checkpoint);
    this.requests.push({ ...checkpoint });
    const signature = await detachSign(this.#privateKey, new TextEncoder().encode(payload), new Date(checkpoint.at));
    return { keyId: this.keyId, payload, signature };
  }
}
