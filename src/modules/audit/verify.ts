import type { Db } from '#db/connection.js';
import { auditPublicKeys, type SigningKeyRecord } from '#db/repos/signing-keys.js';
import { AUDIT_GENESIS, auditHash, checkpointPayload } from '#domain/audit.js';
import { LockmasterError } from '#domain/errors.js';
import { KEY_FINGERPRINT } from '#domain/signing-key.js';
import type { CheckpointVerifier } from './checkpoint-verifier.js';
import {
  DEFAULT_PAGE_SIZE,
  type StoredCheckpoint,
  StoredCheckpointCursor,
  type StoredEvent,
  storedEventPages,
  validPageSize,
} from './stored-rows.js';
import type { AuditHead, AuditVerification } from './types.js';

// `lockmaster audit verify` (SEC-21, docs/05 0002_audit_chain) : parcours de la chaîne par tranches, en
// mémoire bornée. Chaque hachage est recalculé depuis les colonnes stockées ; les numéros se suivent ; la
// première entrée part de la genèse ou, après une purge, du point de contrôle qui la précède exactement.
// Chaque point de contrôle est signé par la clé d'audit qu'il désigne (clés retirées comprises), à une
// date proche de son `at` (un `at` antidaté ne passe pas), et porte le hachage de l'entrée couverte si elle
// existe encore. Une tête en deçà du dernier point de contrôle est une troncature ; une ancre exportée hors
// hôte (entrée ou point de contrôle, retrouvé avec son hachage) détecte aussi la troncature au-delà. La
// première anomalie rencontrée, dans l'ordre des numéros, est rendue. Un résultat OK dit ce qu'il garantit
// (`anchored`, `keysPinned`, `uncovered`, src/modules/audit/types.ts). Codes d'erreur des options :
// AUDIT_VERIFY_OPTIONS.
// Les signatures sont vérifiées à leur propre date : une clé d'audit expirée ou retirée depuis garde ses
// points vérifiables ; une révocation forte (compromission, sans motif) les invalide tous, une révocation
// « retirée » ou « remplacée » ne vaut qu'à partir de sa date (src/infra/crypto/openpgp.ts). Ces révocations sont
// lues dans signing_key, que réécrit qui accède au fichier : face à lui, révoquer une clé épinglée, c'est
// retirer son empreinte de `trustedFingerprints` (tous ses points sont alors refusés).
// Les tranches sont lues hors transaction : à lancer sur une connexion dédiée, sans purge concurrente.

export interface VerifyAuditOptions {
  verifier: CheckpointVerifier;
  /**
   * Tête exportée hors hôte : l'entrée ou le point de contrôle `seq` doit exister avec ce hachage. Pour
   * tenir après une purge, l'ancre doit être un point de contrôle exporté.
   */
  anchor?: AuditHead;
  /**
   * Écart permis entre la date de la signature et le `at` d'un point de contrôle (ms, 5 min par défaut).
   * Au moins égal au `max_clock_skew` du signataire (5 min par défaut, jusqu'à 1 h) : sinon des points
   * signés à bon droit seraient refusés. `lockmaster audit verify` le lira dans la configuration.
   */
  toleranceMs?: number;
  /** Entrées lues par tranche (1 à 1000, 500 par défaut). */
  pageSize?: number;
  /**
   * Empreintes des clés d'audit obtenues hors de la base (signataire, opérateur) : un point de contrôle
   * signé par une autre clé est refusé. Sans elles (`keysPinned: false`), les clés lues en base font foi,
   * et qui réécrit le fichier peut y substituer sa clé et re-signer des points de contrôle. Même avec
   * elles, la suppression de tous les points de contrôle et la troncature de la queue ne se voient
   * qu'avec une ancre ; réciproquement, sans elles, une ancre qui désigne un point de contrôle peut être
   * « retrouvée » dans un point forgé : ancre et empreintes vont ensemble. Liste vide refusée. Une clé
   * compromise se révoque en retirant son empreinte : la révocation gardée en base ne lie pas l'attaquant.
   */
  trustedFingerprints?: readonly string[];
  signal?: AbortSignal;
}

export const DEFAULT_CHECKPOINT_TOLERANCE_MS = 5 * 60_000;

type FailureCode = Extract<AuditVerification, { ok: false }>['code'];
const SHA256 = /^[0-9a-f]{64}$/;

class VerifyFailure {
  constructor(
    readonly code: FailureCode,
    readonly at: number,
  ) {}
}

/** Empreintes épinglées en minuscules (forme de signing_key.fingerprint) ; null si non fournies. */
function pinnedFingerprints(options: VerifyAuditOptions): Set<string> | null {
  if (options.trustedFingerprints === undefined) return null;
  const pinned = options.trustedFingerprints.map((fingerprint) => String(fingerprint).toLowerCase());
  if (pinned.length === 0 || !pinned.every((fingerprint) => KEY_FINGERPRINT.test(fingerprint))) {
    throw new LockmasterError('AUDIT_VERIFY_OPTIONS', "empreinte de clé d'audit épinglée invalide");
  }
  return new Set(pinned);
}

function validateOptions(options: VerifyAuditOptions): void {
  const { anchor, toleranceMs, pageSize } = options;
  const anchorValid =
    anchor === undefined || (Number.isSafeInteger(anchor.seq) && anchor.seq >= 1 && SHA256.test(anchor.hash));
  const toleranceValid = toleranceMs === undefined || (Number.isSafeInteger(toleranceMs) && toleranceMs >= 0);
  if (!anchorValid || !toleranceValid || (pageSize !== undefined && !validPageSize(pageSize))) {
    throw new LockmasterError('AUDIT_VERIFY_OPTIONS', 'options de vérification invalides (ancre, tolérance, tranche)');
  }
}

const recomputed = (row: StoredEvent) =>
  auditHash({
    prevHash: row.prev_hash,
    seq: row.seq,
    at: row.at,
    actor: row.actor,
    ip: row.ip,
    action: row.action,
    target: row.target,
    details: row.details,
  });

class ChainWalk {
  readonly #options: VerifyAuditOptions;
  readonly #keys: Map<string, SigningKeyRecord>;
  readonly #tolerance: number;
  readonly checkpoints: StoredCheckpointCursor;
  /** Dernière entrée vérifiée ; null avant la première. */
  head: AuditHead | null = null;
  /** Dernier point de contrôle vérifié : ancre de la première entrée après purge. */
  lastCheckpoint: StoredCheckpoint | null = null;
  /** Numéro de la première entrée rencontrée. */
  firstSeq: number | null = null;
  /** L'ancre a été retrouvée, comme entrée ou comme point de contrôle, avec son hachage. */
  anchorSeen = false;
  count = 0;
  checkpointCount = 0;

  constructor(db: Db, options: VerifyAuditOptions) {
    this.#options = options;
    const trusted = pinnedFingerprints(options);
    const keys = auditPublicKeys(db).filter((key) => trusted === null || trusted.has(key.fingerprint));
    this.#keys = new Map(keys.map((key) => [key.id, key]));
    this.#tolerance = options.toleranceMs ?? DEFAULT_CHECKPOINT_TOLERANCE_MS;
    this.checkpoints = new StoredCheckpointCursor(db, options.pageSize ?? DEFAULT_PAGE_SIZE);
  }

  async event(row: StoredEvent): Promise<void> {
    for (let cp = this.checkpoints.peek(); cp !== undefined && cp.seq < row.seq; cp = this.checkpoints.peek()) {
      await this.checkpoint(this.checkpoints.shift() ?? cp);
    }
    const previous = this.#previous(row.seq);
    if (previous === null || row.seq !== previous.seq + 1) throw new VerifyFailure('SEQ_GAP', row.seq);
    if (row.prev_hash !== previous.hash || recomputed(row) !== row.hash) {
      throw new VerifyFailure('CHAIN_BROKEN', row.seq);
    }
    const covering = this.checkpoints.peek();
    if (covering?.seq === row.seq) {
      await this.checkpoint(covering);
      this.checkpoints.shift();
      if (covering.hash !== row.hash) throw new VerifyFailure('CHECKPOINT_MISMATCH', row.seq);
    }
    this.#meetAnchor(row.seq, row.hash);
    this.firstSeq ??= row.seq;
    this.head = { seq: row.seq, hash: row.hash };
    this.count++;
  }

  /** Entrée que `seq` doit prolonger : la précédente, la genèse, ou le point de contrôle de la purge. */
  #previous(seq: number): AuditHead | null {
    if (this.head !== null) return this.head;
    if (seq === 1) return { seq: 0, hash: AUDIT_GENESIS };
    const anchor = this.lastCheckpoint;
    return anchor?.seq === seq - 1 ? { seq: anchor.seq, hash: anchor.hash } : null;
  }

  async checkpoint(row: StoredCheckpoint): Promise<void> {
    this.#options.signal?.throwIfAborted();
    const key = row.key_id === null ? undefined : this.#keys.get(row.key_id);
    let payload: string;
    try {
      payload = checkpointPayload({ seq: row.seq, hash: row.hash, at: row.at });
    } catch {
      throw new VerifyFailure('CHECKPOINT_SIGNATURE', row.seq);
    }
    const signedAt =
      key === undefined
        ? null
        : await this.#options.verifier.signedAt({
            publicKey: key.publicKey,
            fingerprint: key.fingerprint,
            payload,
            signature: row.signature,
          });
    if (signedAt === null || Math.abs(signedAt - row.at) > this.#tolerance) {
      throw new VerifyFailure('CHECKPOINT_SIGNATURE', row.seq);
    }
    this.#meetAnchor(row.seq, row.hash);
    this.lastCheckpoint = row;
    this.checkpointCount++;
  }

  /** Ligne de numéro `seq` (entrée ou point de contrôle) : si c'est celle de l'ancre, même hachage exigé. */
  #meetAnchor(seq: number, hash: string): void {
    const { anchor } = this.#options;
    if (anchor?.seq !== seq) return;
    if (anchor.hash !== hash) throw new VerifyFailure('ANCHOR_MISMATCH', seq);
    this.anchorSeen = true;
  }

  /**
   * Après la dernière entrée : points de contrôle restants (troncature si des entrées existent), puis
   * ancre jamais retrouvée (entrée et point de contrôle disparus, ou entrée purgée sans point de contrôle).
   */
  async finish(): Promise<void> {
    for (let cp = this.checkpoints.shift(); cp !== undefined; cp = this.checkpoints.shift()) {
      await this.checkpoint(cp);
      if (this.head !== null) throw new VerifyFailure('TRUNCATED', cp.seq);
    }
    const { anchor } = this.#options;
    if (anchor !== undefined && !this.anchorSeen) throw new VerifyFailure('ANCHOR_MISMATCH', anchor.seq);
  }

  /** Entrées après le dernier point de contrôle (toutes si aucun ne les couvre). */
  uncovered(): number {
    if (this.head === null || this.firstSeq === null) return 0;
    return this.head.seq - Math.max(this.lastCheckpoint?.seq ?? 0, this.firstSeq - 1);
  }
}

/** Vérifie toute la chaîne d'audit de `db` ; rend la première anomalie, ou le décompte vérifié. */
export async function verifyAudit(db: Db, options: VerifyAuditOptions): Promise<AuditVerification> {
  validateOptions(options);
  const walk = new ChainWalk(db, options);
  try {
    for (const page of storedEventPages(db, options.pageSize ?? DEFAULT_PAGE_SIZE)) {
      options.signal?.throwIfAborted();
      for (const row of page) await walk.event(row);
    }
    await walk.finish();
  } catch (error) {
    if (error instanceof VerifyFailure) return { ok: false, code: error.code, at: error.at };
    throw error;
  }
  return {
    ok: true,
    count: walk.count,
    head: walk.head,
    checkpoints: walk.checkpointCount,
    anchored: walk.anchorSeen,
    keysPinned: options.trustedFingerprints !== undefined,
    uncovered: walk.uncovered(),
  };
}
