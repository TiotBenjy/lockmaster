import { verifyDetachedSignedAt } from '#crypto/openpgp.js';
import { LockmasterError } from '#domain/errors.js';

// Vérification de la signature d'un point de contrôle d'audit (SEC-21, ADR-0009 `audit-checkpoint`) :
// interface injectée dans verifyAudit (src/modules/audit/verify.ts), implémentée en OpenPGP. Toute implémentation
// (faux de test/fakes/checkpoint-verifier.ts compris) passe test/contracts/checkpoint-verifier.contract.ts.

export interface CheckpointSignatureInput {
  /** Clé publique d'audit en armure (signing_key.public_key). */
  publicKey: string;
  /** Empreinte enregistrée de cette clé : la clé publique doit l'avoir. */
  fingerprint: string;
  /** Octets signés : checkpointPayload({seq, hash, at}). */
  payload: string;
  /** Signature détachée en armure. */
  signature: string;
}

export interface CheckpointVerifier {
  /**
   * Date de création (ms UTC) d'une signature valide de `payload` par la clé désignée ; null si la
   * signature, la clé ou l'empreinte ne conviennent pas. Ne lève pas pour une donnée invalide.
   */
  signedAt(input: CheckpointSignatureInput): Promise<number | null>;
}

const OPENPGP_REFUSALS = new Set(['OPENPGP_KEY_INVALID', 'OPENPGP_SIGNATURE_INVALID']);

export class OpenPgpCheckpointVerifier implements CheckpointVerifier {
  async signedAt(input: CheckpointSignatureInput): Promise<number | null> {
    const data = new TextEncoder().encode(input.payload);
    try {
      const created = await verifyDetachedSignedAt(input.publicKey, input.fingerprint, data, input.signature);
      return created.getTime();
    } catch (error) {
      if (error instanceof LockmasterError && OPENPGP_REFUSALS.has(error.code)) return null;
      throw error;
    }
  }
}
