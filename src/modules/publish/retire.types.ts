import type { Verdict } from '#db/repos/decisions.types.js';
import type { PackageState } from '#db/repos/packages.types.js';
import type { DecisionInput, TransitionDeps } from '#pipeline/transition.types.js';

// Types du retrait d'un paquet publié (docs/04 §5, S11, ADR-0003). Le code est dans retire.ts (état, canaux,
// générations, jobs) et retire-job.ts (suppression du fichier sur les cibles).
//
// Utilisation (job `cve.rematch`, nouvelle signature ClamAV), dans la transaction de l'appelant :
//   retirePackage(t, { recorder, newId }, { packageId, cause: 'cve', actor: 'system', now, decision })
// puis réveil de la file de jobs. La suppression des fichiers et la nouvelle génération suivent par les jobs
// `publish.retire` et `publish` ; l'appelant n'écrit jamais lui-même vers une cible.

/** `cve` : verdict aggravé au re-matching (option `retire` du dépôt) ; `malware` : rejet définitif. */
export type RetireCause = 'cve' | 'malware';

/** Décision de politique qui motive un retrait pour CVE : le verdict aggravé, `review` ou `block`. */
export interface RetireDecision extends Pick<DecisionInput, 'ruleId' | 'reason'> {
  verdict: Extract<Verdict, 'review' | 'block'>;
}

interface RetireRequestBase {
  packageId: string;
  /** Acteur d'audit : `system` pour un job. */
  actor: string;
  ip?: string | null;
  now: number;
}

/** Retrait pour CVE : le paquet passe en `pending_review` (événement `rematch_retire`). */
export interface CveRetireRequest extends RetireRequestBase {
  cause: 'cve';
  decision: RetireDecision;
}

/** Retrait pour malware : le paquet passe en `rejected` de cause `malware`, qui ne se lève jamais. */
export interface MalwareRetireRequest extends RetireRequestBase {
  cause: 'malware';
}

export type RetireRequest = CveRetireRequest | MalwareRetireRequest;

export type RetireDeps = TransitionDeps;

export interface RetireOutcome {
  /** `already_retired` : le paquet l'était déjà, rien n'a été écrit (retrait idempotent). */
  status: 'retired' | 'already_retired';
  state: PackageState;
  /** Canaux dont la publication a été mise en file. */
  channels: string[];
  /** Nombre de générations marquées `purged`. */
  purged: number;
}

/** Génération marquée `purged` par un retrait : canal (nom) et numéro, repris dans l'audit. */
export interface PurgedGeneration {
  channel: string;
  number: number;
}

/** Bilan de la suppression des fichiers d'un paquet retiré. */
export interface RetireCleanupResult {
  /** Chemins supprimés (relatifs à public/). */
  paths: string[];
  /** Cibles où ils l'ont été. */
  targets: string[];
}
