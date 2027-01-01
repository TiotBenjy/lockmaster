import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { RematchPackageLabel } from '#db/repos/rematch.types.js';
import type { Tx } from '#db/tx.js';
import type { IdGenerator } from '#domain/id.js';
import type { PolicyDocument, PolicyVerdict, RematchAction } from '#domain/policy.types.js';
import type { Clock } from '#domain/ports.js';
import type { DailyTime } from '#jobs/daily.types.js';
import type { Logger } from '#log';
import type { VulnScanner } from '#scan/types.js';
import type { ReviewRule } from './policy-summary.types.js';
import type { DecisionInput } from './transition.types.js';

// Types du re-matching quotidien (docs/04 §5). Le code est dans rematch.ts (job), rematch-package.ts (un
// paquet), rematch-facts.ts (faits de la politique) et rematch-report.ts (lecture des aggravations).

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

/** Paquet visé par une aggravation ou un échec, tel que le reçoit l'observateur. */
export type RematchSubject = RematchPackageLabel;

/** Aggravation enregistrée : ce que reçoit l'observateur et ce que garde l'audit `pkg.rematch_escalated`. */
export interface RematchEscalation extends RematchSubject {
  /** Dernier verdict de politique enregistré avant ce passage (null : aucun). */
  from: PolicyVerdict | null;
  to: EscalatedVerdict;
  action: RematchAction;
  /** Retrait dû mais refusé : le plafond de retraits du passage était atteint. */
  retireCapped: boolean;
  /**
   * Couples règle-vulnérabilité de niveau revue ou blocage absents de l'évaluation acceptée à l'approbation
   * (et, pour `notify`, du passage précédent) : ce qui motive l'aggravation. Listes bornées, total exact.
   */
  unaccepted: ReviewRule[];
  /** Toutes les règles déclenchées, listes bornées. */
  rules: ReviewRule[];
}

/** Premier échec d'une série pour un paquet : son état ne change pas, mais il n'est plus réévalué. */
export interface RematchFailure extends RematchSubject {
  code: string;
}

/**
 * Prévenu une fois la transaction validée. Point d'extension des notifications de M8 (e-mail, webhooks) ;
 * aucun envoi n'existe encore.
 */
export interface RematchObserver {
  escalated(escalation: RematchEscalation): void;
  /** Premier échec d'une série ; les passages suivants en échec ne le rappellent pas. */
  failed(failure: RematchFailure): void;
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
  /**
   * Retraits automatiques au plus sur 24 heures glissantes, comptés en base (défaut REMATCH_MAX_RETIREMENTS,
   * rematch.ts) : au-delà, le job cesse de retirer et notifie. Une vague d'aggravations, vraie ou provoquée,
   * ne vide pas un dépôt en une nuit, même sur des passages répétés.
   */
  maxRetirementsPerDay?: number;
  observer?: RematchObserver;
  /** Réveille l'exécuteur de jobs : un retrait met des publications en file. */
  notifyJobs: () => void;
}

/** Mise en file de cve.rematch pour les jobs qui le précèdent (grype.db_update, feeds.refresh). */
export interface RematchScheduleOptions {
  readonly db: Db;
  readonly clock: Clock;
  readonly newId: () => string;
  /** Début du cycle quotidien : `[feeds] refresh_at`, heure locale. */
  readonly cycleAt: DailyTime;
  /** Journal du plafond de passages par cycle (`cve.rematch.cycle_capped`). */
  readonly logger: Logger;
  /** Réveille l'exécuteur du job. */
  readonly notify: () => void;
}

/** Issue du re-matching d'un paquet. */
export type RematchPackageOutcome =
  /** Même verdict qu'au passage précédent : aucune décision écrite. */
  | { status: 'unchanged' }
  /** Verdict changé sans aggravation (adouci, ou resté publiable) : décision enregistrée. */
  | { status: 'changed'; verdict: PolicyVerdict }
  | { status: 'escalated'; escalation: RematchEscalation }
  /** Le paquet n'est plus approuvé, a été réapprouvé ou l'horloge a reculé : rien n'est écrit. */
  | { status: 'skipped' };

/** Bilan d'un passage, journalisé et audité (`cve.rematch`). */
export interface RematchSummary {
  checked: number;
  changed: number;
  escalated: number;
  retired: number;
  /** Retraits dus mais notifiés seulement, le plafond du passage étant atteint. */
  retireCapped: number;
  skipped: number;
  failed: number;
  /** Premiers paquets en échec, avec le code stable de l'erreur. */
  failures: Pick<RematchFailure, 'packageId' | 'code'>[];
}
