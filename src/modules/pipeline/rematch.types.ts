import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { Tx } from '#db/tx.js';
import type { IdGenerator } from '#domain/id.js';
import type { PolicyDocument, PolicyVerdict } from '#domain/policy.types.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import type { VulnScanner } from '#scan/types.js';
import type { ReviewRule } from './policy-summary.types.js';
import type { DecisionInput } from './transition.types.js';

// Types du re-matching quotidien (docs/04 §5). Le code est dans rematch.ts (job), rematch-package.ts (un
// paquet), rematch-facts.ts (faits de la politique) et rematch-report.ts (lecture des aggravations).

/** Conduite d'un dépôt quand le re-matching aggrave le verdict d'un paquet publié. */
export type RematchAction = 'notify' | 'retire';

/** Verdict aggravé qui motive un retrait. */
export type EscalatedVerdict = Extract<PolicyVerdict, 'review' | 'block'>;

export interface RematchRetireRequest {
  packageId: string;
  now: number;
  /** Décision de politique aggravée ; la transition `rematch_retire` l'insère. */
  decision: Pick<DecisionInput, 'ruleId' | 'reason'> & { verdict: EscalatedVerdict };
}

/**
 * Retrait d'un paquet publié dans la transaction du re-matching (option `retire`) : transition
 * `rematch_retire`, sortie des canaux, purge des cibles par les jobs de publication. Implémenté par
 * `retirePackage` (src/modules/publish/retire.ts).
 */
export interface RematchRetirer {
  retire(t: Tx, request: RematchRetireRequest): void;
}

/** Option `retire` des dépôts ; absente, toute aggravation est notifiée (`notify`, le défaut). */
export interface RematchRetirement {
  /** Conduite du dépôt d'après la politique en vigueur. */
  actionFor(policy: PolicyDocument, repoName: string): RematchAction;
  retirer: RematchRetirer;
}

/** Aggravation enregistrée : ce que reçoit l'observateur et ce que garde l'audit `pkg.rematch_escalated`. */
export interface RematchEscalation {
  packageId: string;
  repoName: string;
  name: string;
  version: string;
  arch: string;
  /** Dernier verdict de politique enregistré avant ce passage (null : aucun). */
  from: PolicyVerdict | null;
  to: EscalatedVerdict;
  action: RematchAction;
  /** Règles déclenchées, vulnérabilités listées bornées. */
  rules: ReviewRule[];
}

/**
 * Prévenu de chaque aggravation une fois la transaction validée. Point d'extension des notifications de M8
 * (e-mail, webhooks) ; aucun envoi n'existe encore.
 */
export interface RematchObserver {
  escalated(escalation: RematchEscalation): void;
}

export interface RematchDeps {
  db: Db;
  recorder: AuditRecorder;
  clock: Clock;
  newId: IdGenerator;
  logger: Logger;
  /** Partagé avec le pipeline (SerialVulnScanner) : une seule analyse Grype à la fois. */
  vulns: VulnScanner;
  retirement?: RematchRetirement;
  observer?: RematchObserver;
  /** Réveille l'exécuteur de jobs : un retrait met des publications en file. */
  notifyJobs: () => void;
}

/** Issue du re-matching d'un paquet. */
export type RematchPackageOutcome =
  /** Même verdict qu'au passage précédent : aucune décision écrite. */
  | { status: 'unchanged' }
  /** Verdict changé sans aggravation (adouci, ou resté publiable) : décision enregistrée. */
  | { status: 'changed'; verdict: PolicyVerdict }
  | { status: 'escalated'; escalation: RematchEscalation }
  /** Le paquet n'est plus approuvé (supprimé, retiré entre-temps) : rien n'est écrit. */
  | { status: 'skipped' };

/** Bilan d'un passage, journalisé et audité (`cve.rematch`). */
export interface RematchSummary {
  checked: number;
  changed: number;
  escalated: number;
  retired: number;
  skipped: number;
  failed: number;
  /** Premiers paquets en échec, avec le code stable de l'erreur. */
  failures: { packageId: string; code: string }[];
}
