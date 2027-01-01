import type { Db } from '#db/connection.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import type { Tx } from '#db/tx.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';

// Types de l'exécution des jobs (docs/01 §4). Le code est dans runner.ts.

/** Traite un job ; une exception le fait rejouer plus tard (code stable seulement en base). */
export type JobHandler = (job: JobRecord, signal: AbortSignal) => Promise<void>;

/**
 * Conclut ce qu'un job abandonné laisse en plan, dans la transaction de l'abandon ; `code` est sa dernière erreur. Une
 * exception annule l'abandon et, à la reprise des jobs interrompus, empêche le démarrage : n'en lever que pour une
 * panne de la base.
 */
export type JobAbandonHandler = (t: Tx, job: JobRecord, code: string, now: number) => void;

export interface JobRunnerOptions {
  db: Db;
  clock: Clock;
  logger: Logger;
  handlers: Readonly<Record<string, JobHandler>>;
  /** Intervalle de scrutation de la file (ms). */
  pollMs?: number;
  /** Nombre maximal de tentatives avant abandon (état failed). */
  maxAttempts?: number;
  /**
   * Types jamais abandonnés, rejoués indéfiniment au délai plafonné : ceux dont l'abandon laisserait un
   * risque en place (retrait d'un paquet des cibles). Chaque échec reste visible par son propre signal.
   */
  unlimitedRetryKinds?: readonly string[];
  /**
   * Types dont les cinq premiers essais, une fois dus, passent avant les autres jobs dus : ceux qui ne doivent pas
   * attendre la fin d'un lot (retrait d'un paquet des cibles). Les rejeux suivants reprennent l'ordre normal.
   */
  priorityKinds?: readonly string[];
  /**
   * Types qu'un arrêt brutal ne doit pas retarder (retrait d'un paquet des cibles) : repris en une minute au plus et
   * avant les autres jobs dus, quel que soit leur nombre de tentatives. À ne pas donner à un type qui peut lui-même
   * épuiser la mémoire : son délai croissant freine la boucle d'arrêts.
   */
  promptResumeKinds?: readonly string[];
  /**
   * Types que les types prioritaires ne doivent pas priver de l'exécuteur : après `after` jobs d'autres types, le plus
   * ancien job dû de ceux-ci passe, quel que soit son nombre de tentatives.
   */
  reservedTurn?: { readonly kinds: readonly string[]; readonly after: number };
  /** Par type de job ; sans objet pour un type jamais abandonné (`unlimitedRetryKinds`). */
  onAbandoned?: Readonly<Record<string, JobAbandonHandler>>;
  /**
   * Condition de prise d'un job, relue avant chaque prise : fausse, les jobs attendent en file sans tentative
   * consommée, jusqu'à la scrutation suivante où elle est vraie (antivirus non prêt, SEC-14).
   */
  canClaim?: () => boolean;
}
