import type { Db } from '#db/connection.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';

// Types de l'exécution des jobs (docs/01 §4). Le code est dans runner.ts.

/** Traite un job ; une exception le fait rejouer plus tard (code stable seulement en base). */
export type JobHandler = (job: JobRecord, signal: AbortSignal) => Promise<void>;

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
   * Condition de prise d'un job, relue avant chaque prise : fausse, les jobs attendent en file sans tentative
   * consommée, jusqu'à la scrutation suivante où elle est vraie (antivirus non prêt, SEC-14).
   */
  canClaim?: () => boolean;
}
