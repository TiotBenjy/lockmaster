import { openPgpFingerprint } from '../crypto/openpgp.js';
import type { Db } from '../db/connection.js';
import { activeAuditKey, insertSigningKey, type SigningKeyRecord } from '../db/repos/signing-keys.js';
import type { Tx } from '../db/tx.js';
import { LockmasterError } from '../domain/errors.js';
import type { Clock } from '../domain/ports.js';
import type { PublicSigningKey } from '../domain/signer-protocol.js';
import type { Logger } from '../log.js';
import type { SignerClient } from '../signer-client/client.js';
import type { AuditRecorder } from './types.js';

// Clé d'audit dédiée (SEC-21, SEC-06, ADR-0009), pour `lockmaster init`. Idempotent :
// - clé d'audit active en base et présente chez le signataire -> rien à faire ;
// - clé active en base sans équivalent chez le signataire -> AUDIT_KEY_MISMATCH (jamais d'écrasement) ;
// - aucune clé en base mais une clé d'audit active chez le signataire (init interrompu après generate-key,
//   ou generate-key concurrent : KEY_EXISTS) -> adoptée ;
// - sinon generate-key (purpose audit, sans identité de dépôt).
// La partie publique rendue est vérifiée (usage, type, absence d'identité, empreinte recalculée, aucune
// partie privée) avant d'être gardée ; insertion et entrée d'audit (`key.create` ou `key.adopt`) dans la
// même transaction. Le certificat de révocation n'est rendu qu'à la génération : l'appelant l'affiche une
// fois ; il n'est ni stocké, ni journalisé, ni audité.

export interface AuditKeyDeps {
  db: Db;
  signer: Pick<SignerClient, 'listKeys' | 'generateKey'>;
  recorder: AuditRecorder;
  /** Transaction de la base de l'application (`tx(db, fn)` en production). */
  transaction: <T>(fn: (t: Tx) => T) => T;
  clock: Clock;
  /** Acteur de l'entrée d'audit, `cli:<utilisateur>` pour `lockmaster init`. */
  actor: string;
  logger: Logger;
}

export type AuditKeyResult =
  | { outcome: 'existing' | 'adopted'; key: SigningKeyRecord }
  | { outcome: 'generated'; key: SigningKeyRecord; revocationCertificate: string };

const invalid = (reason: string) => new LockmasterError('AUDIT_KEY_INVALID', `clé d'audit du signataire : ${reason}`);

async function auditKeysOf(signer: AuditKeyDeps['signer']): Promise<PublicSigningKey[]> {
  return (await signer.listKeys()).filter((key) => key.purpose === 'audit' && key.state !== 'retired');
}

/** Clé d'audit active du signataire, ou null s'il n'en a aucune ; une lignée en rotation est refusée. */
function activeRemote(keys: PublicSigningKey[]): PublicSigningKey | null {
  if (keys.length === 0) return null;
  const active = keys.find((key) => key.state === 'active');
  if (active === undefined) {
    throw new LockmasterError('AUDIT_KEY_STATE', "clé d'audit du signataire en rotation : terminer la rotation");
  }
  return active;
}

/** Partie publique vérifiée, prête à garder dans signing_key. */
async function verified(key: PublicSigningKey): Promise<SigningKeyRecord> {
  if (key.purpose !== 'audit' || key.kind !== 'openpgp' || key.identity !== null || key.state !== 'active') {
    throw invalid('usage, type, identité ou état inattendus');
  }
  let fingerprint: string;
  try {
    fingerprint = await openPgpFingerprint(key.publicKey);
  } catch {
    throw invalid('partie publique illisible');
  }
  if (fingerprint !== key.fingerprint) throw invalid("l'empreinte ne correspond pas à la clé publique");
  const { id, kind, purpose, publicKey, state, createdAt, expiresAt } = key;
  return { id, kind, purpose, repoId: null, fingerprint, publicKey, state, createdAt, expiresAt };
}

function keep(deps: AuditKeyDeps, key: SigningKeyRecord, action: 'key.create' | 'key.adopt'): void {
  deps.transaction((t) => {
    insertSigningKey(t, key);
    deps.recorder.record(t, {
      at: deps.clock.now().getTime(),
      actor: deps.actor,
      ip: null,
      action,
      target: key.id,
      details: { purpose: 'audit', fingerprint: key.fingerprint },
    });
  });
  deps.logger.info({ event: 'audit.key.ensured', action, keyId: key.id, fingerprint: key.fingerprint });
}

async function adopt(deps: AuditKeyDeps, remote: PublicSigningKey): Promise<AuditKeyResult> {
  const key = await verified(remote);
  keep(deps, key, 'key.adopt');
  return { outcome: 'adopted', key };
}

async function generate(deps: AuditKeyDeps): Promise<AuditKeyResult> {
  let generated: Awaited<ReturnType<AuditKeyDeps['signer']['generateKey']>>;
  try {
    generated = await deps.signer.generateKey({ purpose: 'audit' });
  } catch (error) {
    // Une clé d'audit est apparue depuis list-keys (generate-key concurrent) : l'adopter.
    if (!(error instanceof LockmasterError) || error.code !== 'KEY_EXISTS') throw error;
    const appeared = activeRemote(await auditKeysOf(deps.signer));
    if (appeared === null) throw error;
    return adopt(deps, appeared);
  }
  const key = await verified(generated.key);
  if (generated.revocationCertificate === undefined) {
    throw new LockmasterError('AUDIT_KEY_REVOCATION_MISSING', 'certificat de révocation absent (SEC-06)');
  }
  keep(deps, key, 'key.create');
  return { outcome: 'generated', key, revocationCertificate: generated.revocationCertificate };
}

export async function ensureAuditKey(deps: AuditKeyDeps): Promise<AuditKeyResult> {
  const stored = activeAuditKey(deps.db);
  const remote = await auditKeysOf(deps.signer);
  if (stored !== null) {
    const same = remote.some(
      (key) => key.id === stored.id && key.fingerprint === stored.fingerprint && key.publicKey === stored.publicKey,
    );
    if (!same) {
      throw new LockmasterError(
        'AUDIT_KEY_MISMATCH',
        "la clé d'audit active de l'application est inconnue du signataire : vérifier l'installation",
      );
    }
    return { outcome: 'existing', key: stored };
  }
  const existing = activeRemote(remote);
  return existing === null ? generate(deps) : adopt(deps, existing);
}
