import { verifyDetached } from '../crypto/openpgp.js';
import type { Tx } from '../db/tx.js';
import { type CheckpointFields, type CheckpointPolicy, checkpointDue, checkpointPayload } from '../domain/audit.js';
import { LockmasterError } from '../domain/errors.js';
import type { Clock } from '../domain/ports.js';
import type { Logger } from '../log.js';
import type { AuditReader, AuditRecorder, CheckpointRecord, CheckpointSigner, CheckpointWriter } from './types.js';

// Points de contrôle signés de l'audit (docs/05 audit_checkpoint, SEC-21). Déroulé :
// 1. lire la tête ; rien de nouveau depuis le dernier point (hors l'entrée `audit.checkpoint` de ce point)
//    -> ne rien faire ;
// 2. faire signer {seq, hash, at = maintenant} HORS transaction (appel asynchrone au signataire) ;
// 3. vérifier localement : clé d'audit active attendue, contenu égal au point demandé, signature valide
//    avec la clé publique d'audit (signing_key) ;
// 4. écrire le point et son entrée d'audit dans la même transaction (invariant 9).
// Si la tête avance entre 1 et 4, le point reste valable : il couvre `seq`. Tout échec est fail closed :
// rien n'est écrit, l'erreur est typée et journalisée (champ `event`), jamais silencieuse.

export const CHECKPOINT_ACTION = 'audit.checkpoint';

export interface AuditPublicKey {
  id: string;
  /** Clé publique OpenPGP en armure. */
  publicKey: string;
}

export interface CheckpointDeps {
  reader: AuditReader;
  writer: CheckpointWriter;
  recorder: AuditRecorder;
  signer: CheckpointSigner;
  /** Transaction de la base de l'application (`tx(db, fn)` en production). */
  transaction: <T>(fn: (t: Tx) => T) => T;
  clock: Clock;
  /** Clé d'audit active (signing_key) ; null avant `lockmaster init`. */
  auditKey: () => AuditPublicKey | null;
  logger: Logger;
}

const signatureInvalid = (reason: string, options?: ErrorOptions) =>
  new LockmasterError('AUDIT_CHECKPOINT_SIGNATURE_INVALID', `point de contrôle refusé : ${reason}`, options);

/** Tête non couverte par le dernier point de contrôle, ou null s'il n'y a rien de nouveau. */
function uncoveredHead(reader: AuditReader): CheckpointFields | null {
  const head = reader.head();
  const last = reader.lastCheckpoint();
  if (head === null || head.seq <= (last?.seq ?? 0)) return null;
  if (last !== null && head.seq === last.seq + 1) {
    // Seule entrée nouvelle : celle qui a enregistré le dernier point lui-même.
    const [only] = reader.list({ action: CHECKPOINT_ACTION }, { afterSeq: last.seq, limit: 1 });
    if (only?.seq === head.seq && only.details['seq'] === last.seq) return null;
  }
  return { seq: head.seq, hash: head.hash, at: 0 };
}

/** Codes qu'un CheckpointSigner lève lui-même (forme, clé, contenu) : transmis tels quels. */
const SIGNER_LOCAL_CODES = new Set([
  'AUDIT_CHECKPOINT_INVALID',
  'AUDIT_KEY_MISSING',
  'AUDIT_CHECKPOINT_SIGNATURE_INVALID',
  'AUDIT_CHECKPOINT_SIGN_FAILED',
]);

async function requestSignature(deps: CheckpointDeps, fields: CheckpointFields) {
  try {
    return await deps.signer.sign(fields);
  } catch (error) {
    if (error instanceof LockmasterError && SIGNER_LOCAL_CODES.has(error.code)) throw error;
    const cause = error instanceof LockmasterError ? error.code : 'UNEXPECTED';
    throw new LockmasterError('AUDIT_CHECKPOINT_SIGN_FAILED', `signature du point de contrôle refusée (${cause})`, {
      cause: error,
    });
  }
}

/** Vérifie la réponse du signataire avec la clé publique d'audit ; lève sans rien écrire sinon. */
async function verifySigned(
  key: AuditPublicKey,
  fields: CheckpointFields,
  signed: { keyId: string; payload: string; signature: string },
  now: Date,
): Promise<void> {
  if (signed.keyId !== key.id) throw signatureInvalid("clé qui n'est pas la clé d'audit active");
  if (signed.payload !== checkpointPayload(fields)) throw signatureInvalid('contenu signé différent');
  try {
    await verifyDetached(key.publicKey, new TextEncoder().encode(signed.payload), signed.signature, now);
  } catch (error) {
    throw signatureInvalid("signature invalide avec la clé d'audit", { cause: error });
  }
}

/** Écrit le point et son entrée d'audit ; `written` faux si un point existant couvre déjà cette tête. */
function write(
  deps: CheckpointDeps,
  checkpoint: CheckpointRecord & { keyId: string },
): { checkpoint: CheckpointRecord; written: boolean } {
  return deps.transaction((t) => {
    const last = deps.reader.lastCheckpoint();
    // Un point de même numéro ou plus récent écrit entre-temps couvre déjà cette tête.
    if (last !== null && last.seq >= checkpoint.seq) return { checkpoint: last, written: false };
    deps.writer.append(t, checkpoint);
    const { seq, hash, at, keyId } = checkpoint;
    deps.recorder.record(t, {
      at,
      actor: 'system',
      ip: null,
      action: CHECKPOINT_ACTION,
      target: null,
      details: { seq, hash, keyId },
    });
    return { checkpoint: { ...checkpoint }, written: true };
  });
}

function anchorLogger(logger: Logger): Logger {
  return logger.isLevelEnabled('info') ? logger : logger.child({}, { level: 'info' });
}

async function signAndWrite(deps: CheckpointDeps, head: CheckpointFields): Promise<CheckpointRecord> {
  const key = deps.auditKey();
  if (key === null) throw new LockmasterError('AUDIT_KEY_MISSING', "aucune clé d'audit active : lockmaster init");
  const fields = { seq: head.seq, hash: head.hash, at: deps.clock.now().getTime() };
  const signed = await requestSignature(deps, fields);
  await verifySigned(key, fields, signed, deps.clock.now());
  const { checkpoint, written } = write(deps, { ...fields, signature: signed.signature, keyId: key.id });
  if (written) {
    // Le hachage (non secret) part dans le journal : exporté hors hôte par journald, il sert d'ancre. La
    // ligne est écrite même si le journal est réglé au-dessus de info (docs/08).
    anchorLogger(deps.logger).info({
      event: 'audit.checkpoint.created',
      seq: checkpoint.seq,
      hash: checkpoint.hash,
      keyId: checkpoint.keyId,
    });
  } else {
    // Rien d'écrit : un point existant (son seq est journalisé) couvre déjà la tête signée.
    deps.logger.info({ event: 'audit.checkpoint.skipped', seq: checkpoint.seq, signedSeq: fields.seq });
  }
  return checkpoint;
}

/** Point de contrôle de la tête courante, ou null si rien n'est nouveau. */
export async function createCheckpoint(deps: CheckpointDeps): Promise<CheckpointRecord | null> {
  const head = uncoveredHead(deps.reader);
  if (head === null) return null;
  try {
    return await signAndWrite(deps, head);
  } catch (error) {
    const code = error instanceof LockmasterError ? error.code : 'UNEXPECTED';
    const cause = error instanceof Error && error.cause instanceof LockmasterError ? error.cause.code : undefined;
    deps.logger.error({ event: 'audit.checkpoint.failed', code, cause, seq: head.seq });
    throw error;
  }
}

/** Point de contrôle si la politique l'exige (`checkpointDue`), sinon null. */
export async function checkpointIfDue(
  deps: CheckpointDeps,
  policy: CheckpointPolicy,
): Promise<CheckpointRecord | null> {
  const due = checkpointDue(deps.reader.head(), deps.reader.lastCheckpoint(), deps.clock.now().getTime(), policy);
  return due ? createCheckpoint(deps) : null;
}
