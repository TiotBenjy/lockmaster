import { type CheckpointFields, checkpointPayload } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import type { SignerClient } from '#signer-client/client.js';
import type { CheckpointSigner } from './types.js';

// Points de contrôle d'audit signés par le signataire (ADR-0009, demande `audit-checkpoint`, SEC-21), par
// son socket : seule voie vers une signature. Fail closed : point de contrôle mal formé, aucune clé
// d'audit active ou contenu rendu différent de celui demandé -> erreur typée, rien n'est rendu. Un refus
// ou une panne du socket devient AUDIT_CHECKPOINT_SIGN_FAILED, le code reçu restant en `cause`. La
// vérification cryptographique de la signature est faite par l'appelant (src/modules/audit/checkpoint.ts), avec
// la clé publique gardée dans signing_key.

export interface SignerCheckpointOptions {
  client: Pick<SignerClient, 'signAuditCheckpoint'>;
  /** Identifiant de la clé d'audit active (signing_key) ; null avant `lockmaster init`. */
  auditKeyId: () => string | null;
}

export class SignerCheckpointSigner implements CheckpointSigner {
  readonly #options: SignerCheckpointOptions;

  constructor(options: SignerCheckpointOptions) {
    this.#options = options;
  }

  async sign(checkpoint: CheckpointFields): Promise<{ keyId: string; payload: string; signature: string }> {
    // Forme vérifiée avant tout appel (AUDIT_CHECKPOINT_INVALID) ; seuls seq, hash et at partent.
    const expected = checkpointPayload(checkpoint);
    const keyId = this.#options.auditKeyId();
    if (keyId === null) throw new LockmasterError('AUDIT_KEY_MISSING', "aucune clé d'audit active : lockmaster init");
    const { seq, hash, at } = checkpoint;
    let signed: { payload: string; signature: string };
    try {
      signed = await this.#options.client.signAuditCheckpoint(keyId, { seq, hash, at });
    } catch (error) {
      // Tout code venu du socket est enveloppé : un code d'apparence locale (AUDIT_*) n'est jamais transmis.
      const cause = error instanceof LockmasterError ? error.code : 'UNEXPECTED';
      throw new LockmasterError('AUDIT_CHECKPOINT_SIGN_FAILED', `signature du point de contrôle refusée (${cause})`, {
        cause: error,
      });
    }
    if (signed.payload !== expected) {
      throw new LockmasterError(
        'AUDIT_CHECKPOINT_SIGNATURE_INVALID',
        'le signataire a signé un autre contenu que le point de contrôle demandé',
      );
    }
    return { keyId, payload: signed.payload, signature: signed.signature };
  }
}
