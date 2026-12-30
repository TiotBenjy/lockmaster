import type { Tx } from '#db/tx.js';
import type { AuditEventInput, CheckpointFields } from '#domain/audit.js';

// Interfaces de l'audit chaîné (docs/05 audit_event et audit_checkpoint, invariant 9, SEC-21), petites et
// orientées usage (CONVENTIONS.md §SOLID, I) : écrire une entrée, lire la chaîne, ajouter un point de
// contrôle et le faire signer sont quatre rôles distincts. Toute implémentation (SQLite, faux de
// test/fakes/audit.ts) passe la suite test/contracts/audit-recorder.contract.ts.
//
// Noms figés pour les autres branches :
//   AuditRecorder.record(t, event)        -> AuditRecord   (dans la transaction du changement audité)
//   AuditReader.head() / list(filter, page) / lastCheckpoint()
//   CheckpointWriter.append(t, checkpoint)                 (point de contrôle déjà signé)
//   CheckpointSigner.sign({seq, hash, at}) -> {keyId, payload, signature} (via src/infra/signer-client/)
//   AuditVerification : résultat de `lockmaster audit verify`
// Codes d'erreur stables : AUDIT_EVENT_INVALID, AUDIT_DETAILS_INVALID (src/domain/audit.ts), AUDIT_NO_TX
// (Tx d'une transaction déjà close), AUDIT_PAGE_INVALID, AUDIT_CHECKPOINT_INVALID (forme),
// AUDIT_CHECKPOINT_MISMATCH (hachage absent de la chaîne, numéro déjà pris, clé qui n'est pas d'audit),
// AUDIT_CHAIN_MISMATCH (refus du chaînage par la base : base altérée), AUDIT_FILTER_INVALID (filtre de
// `list`), AUDIT_WRITE_FAILED (autre échec d'écriture, cause gardée pour le journal de l'opérateur).

export type { AuditEventInput, CheckpointFields } from '#domain/audit.js';

/** Entrée enregistrée ; `details` sous sa forme canonique (clés triées). */
export interface AuditRecord {
  seq: number;
  at: number;
  actor: string;
  ip: string | null;
  action: string;
  target: string | null;
  details: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

/** Dernière entrée : à exporter hors hôte pour détecter une troncature de fin de chaîne. */
export interface AuditHead {
  seq: number;
  hash: string;
}

/** Filtres de `GET /audit` (docs/06) ; `from` et `to` bornent `at`, inclus. */
export interface AuditFilter {
  actor?: string;
  action?: string;
  target?: string;
  from?: number;
  to?: number;
}

/** Tranche par numéro croissant : entrées de numéro > `afterSeq`, au plus `limit` (1 à 1000). */
export interface AuditPage {
  afterSeq: number;
  limit: number;
}

export interface CheckpointRecord {
  seq: number;
  hash: string;
  at: number;
  /** Signature détachée en armure de `checkpointPayload({seq, hash, at})`. */
  signature: string;
  /** Clé d'audit signataire ; NULL seulement pour une ligne antérieure à la migration 0002. */
  keyId: string | null;
}

export const MAX_AUDIT_PAGE = 1000;

export interface AuditRecorder {
  /** Ajoute l'entrée suivante de la chaîne dans la transaction `t` : annulée avec elle. */
  record(t: Tx, event: AuditEventInput): AuditRecord;
}

export interface AuditReader {
  head(): AuditHead | null;
  list(filter: AuditFilter, page: AuditPage): AuditRecord[];
  /** Point de contrôle de plus grand numéro. */
  lastCheckpoint(): CheckpointRecord | null;
}

export interface CheckpointWriter {
  /**
   * Enregistre un point de contrôle signé ; son hachage doit être celui de l'entrée `seq`. La signature
   * n'est PAS vérifiée ici : l'appelant vérifie, avant `append`, la signature (CheckpointVerifier, clé
   * d'audit active) et l'écart entre sa date et `at`, comme le fera verifyAudit (src/modules/audit/verify.ts).
   */
  append(t: Tx, checkpoint: CheckpointRecord & { keyId: string }): void;
}

export interface CheckpointSigner {
  /**
   * Fait signer {seq, hash, at} par la clé d'audit du signataire. L'appelant vérifie que `payload` égale
   * `checkpointPayload(checkpoint)` avant d'enregistrer quoi que ce soit.
   */
  sign(checkpoint: CheckpointFields): Promise<{ keyId: string; payload: string; signature: string }>;
}

/**
 * Résultat d'une vérification complète ; `at` désigne le numéro d'entrée (ou de point de contrôle) fautif.
 * `anchored`, `keysPinned` et `uncovered` disent ce qu'un résultat OK garantit : sans ancre ni empreintes,
 * seule la cohérence interne est vérifiée (troncature de la queue et suppression de tous les points de
 * contrôle passent alors inaperçues).
 */
export type AuditVerification =
  | {
      ok: true;
      count: number;
      head: AuditHead | null;
      checkpoints: number;
      /** Une ancre exportée hors hôte a été fournie et retrouvée (entrée ou point de contrôle). */
      anchored: boolean;
      /** Les clés d'audit ont été épinglées par des empreintes obtenues hors de la base. */
      keysPinned: boolean;
      /** Entrées après le dernier point de contrôle : non couvertes par une signature. */
      uncovered: number;
    }
  | {
      ok: false;
      code:
        | 'CHAIN_BROKEN'
        | 'SEQ_GAP'
        | 'CHECKPOINT_MISMATCH'
        | 'CHECKPOINT_SIGNATURE'
        | 'TRUNCATED'
        | 'ANCHOR_MISMATCH';
      at: number;
    };
