import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import type { PackageState } from '#db/repos/packages.types.js';
import type { FindingRow } from '#db/repos/review.types.js';
import type { IdGenerator } from '#domain/id.js';
import type { Severity } from '#domain/policy.types.js';
import type { ReviewRule } from './policy-summary.types.js';
import type { WaiverActor } from './waivers.types.js';

// Types de la file de revue et des décisions humaines (docs/04 §4). Le code est dans review.ts.

export type ReviewVerdict = 'allow' | 'block';
export type ReviewSort = 'age' | 'severity';

export interface ReviewQueueOptions {
  now: number;
  /** Filtre sur un dépôt ; sinon tous ceux que l'appelant peut voir. */
  repo?: string;
  sort: ReviewSort;
  /** Vrai si l'appelant peut voir la file de ce dépôt (portée de `review:decide` ou `system:read`). */
  canSee(repoName: string): boolean;
}

export interface ReviewItem {
  id: string;
  repo: string;
  name: string;
  version: string;
  arch: string;
  uploadedBy: string | null;
  /** Entrée dans la file (dernier changement d'état). */
  enteredReviewAt: number;
  /** Échéance de la revue d'après `sla.review_hours` de la politique du dépôt. */
  slaDueAt: number;
  overdue: boolean;
  /** Sévérité la plus haute des constats, null sans constat. */
  maxSeverity: Severity | null;
  findings: FindingRow[];
  /** Règles déclenchées par la dernière évaluation de la politique ; null si son résumé est absent ou illisible. */
  rules: ReviewRule[] | null;
  /** Scripts mainteneur inventoriés à la validation ; null si l'inventaire n'est pas disponible. */
  maintainerScripts: string[] | null;
}

/** Exception créée avec la décision, dans la même transaction, pour le dépôt du paquet. */
export interface DecisionWaiverRequest {
  vulnId: string;
  expiresAt: number;
  /** Faux (défaut) : ce paquet seulement ; vrai : tous les paquets du dépôt. */
  allPackages?: boolean | undefined;
}

export interface ReviewDecisionInput {
  packageId: string;
  verdict: ReviewVerdict;
  /** Justification obligatoire, 20 caractères au moins. */
  reason: string;
  waiver?: DecisionWaiverRequest;
  author: WaiverActor;
  now: number;
}

export interface ReviewDeps {
  db: Db;
  recorder: AuditRecorder;
  newId: IdGenerator;
}

export interface ReviewDecisionResult {
  state: PackageState;
  /** Canal d'entrée quand la décision approuve le paquet. */
  channel: string | null;
  waiverId: string | null;
}
