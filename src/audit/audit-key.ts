import { readOpenPgpPublicKey } from '../crypto/openpgp.js';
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
//   ou generate-key concurrent : KEY_EXISTS) -> adoptée ; son certificat de révocation, rendu une seule
//   fois à la génération, est perdu : le résultat le signale (SEC-06), l'appelant avertit l'opérateur ;
// - sinon generate-key (purpose audit, sans identité de dépôt).
// Le signataire doit avoir exactement une clé d'audit non retirée, active ; sinon AUDIT_KEY_STATE.
// La partie publique rendue est vérifiée (usage, type, absence d'identité, empreinte recalculée, aucune
// partie privée) ; ce qui est gardé vient de la clé lue (armure normalisée, dates), pas du texte reçu.
// Insertion et entrée d'audit (`key.create` ou `key.adopt`) dans la même transaction. Le certificat de
// révocation n'est rendu qu'à la génération : il n'est ni stocké, ni journalisé, ni audité.

export interface AuditKeyDeps {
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
  | { outcome: 'existing'; key: SigningKeyRecord }
  /** Clé adoptée : son certificat de révocation n'est plus disponible (à signaler, rotation conseillée). */
  | { outcome: 'adopted'; key: SigningKeyRecord; revocationCertificateUnavailable: true }
  | { outcome: 'generated'; key: SigningKeyRecord; revocationCertificate: string };

const invalid = (reason: string) => new LockmasterError('AUDIT_KEY_INVALID', `clé d'audit du signataire : ${reason}`);

async function auditKeysOf(signer: AuditKeyDeps['signer']): Promise<PublicSigningKey[]> {
  return (await signer.listKeys()).filter((key) => key.purpose === 'audit' && key.state !== 'retired');
}

/** Clé d'audit du signataire : aucune (null) ou exactement une, active ; tout autre état est refusé. */
function activeRemote(keys: PublicSigningKey[]): PublicSigningKey | null {
  const [only, ...others] = keys;
  if (only === undefined) return null;
  if (others.length > 0 || only.state !== 'active') {
    throw new LockmasterError(
      'AUDIT_KEY_STATE',
      "le signataire doit avoir une seule clé d'audit non retirée, active (rotation en cours ?)",
    );
  }
  return only;
}

/** Partie publique vérifiée, prête à garder dans signing_key : armure et dates lues dans la clé. */
async function verified(key: PublicSigningKey): Promise<SigningKeyRecord> {
  if (key.purpose !== 'audit' || key.kind !== 'openpgp' || key.identity !== null || key.state !== 'active') {
    throw invalid('usage, type, identité ou état inattendus');
  }
  let read: Awaited<ReturnType<typeof readOpenPgpPublicKey>>;
  try {
    read = await readOpenPgpPublicKey(key.publicKey);
  } catch {
    throw invalid('partie publique illisible');
  }
  if (read.fingerprint !== key.fingerprint) throw invalid("l'empreinte ne correspond pas à la clé publique");
  return {
    id: key.id,
    kind: 'openpgp',
    purpose: 'audit',
    repoId: null,
    fingerprint: read.fingerprint,
    publicKey: read.armored,
    state: 'active',
    createdAt: read.createdAt,
    expiresAt: read.expiresAt,
  };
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
  deps.logger.warn({ event: 'audit.key.revocation_unavailable', keyId: key.id, fingerprint: key.fingerprint });
  return { outcome: 'adopted', key, revocationCertificateUnavailable: true };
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
  // Lecture par la transaction fournie : en root, `lockmaster init` n'accède à la base que sous
  // l'identité du service (src/cli/privileges.ts).
  const stored = deps.transaction((t) => activeAuditKey(t));
  const remote = await auditKeysOf(deps.signer);
  if (stored !== null) {
    // L'empreinte lie la clé publique : la partie gardée est normalisée, le texte reçu peut différer.
    const same = remote.some((key) => key.id === stored.id && key.fingerprint === stored.fingerprint);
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
