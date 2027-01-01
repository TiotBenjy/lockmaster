import { claimJob, completeJob, failJob, INTERRUPTED, interruptedJobs, resumeInterruptedJob } from '#db/repos/jobs.js';
import type { JobRecord } from '#db/repos/jobs.types.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobRunnerOptions } from './types.js';

// Exécution des jobs persistants (docs/01 §4) : un job à la fois par exécuteur. Un exécuteur ne traite que
// les types de ses gestionnaires : un job long (mise à jour de la base Grype) a son propre exécuteur et ne
// retarde pas les autres. Reprise au démarrage (running -> queued), pour ces seuls types, avec le délai d'un échec
// dès la deuxième tentative interrompue. Un échec est
// rejoué avec un délai croissant (30 s, 1 min, 2 min... plafonné à 15 min) : une cible en panne est
// retentée sans bloquer la file. Après le maximum de tentatives, le job est abandonné, sauf pour un type
// déclaré sans plafond (`unlimitedRetryKinds`). Seul le code d'erreur stable est enregistré. L'arrêt
// annule le job en cours par AbortSignal ; il est repris au démarrage suivant. Un exécuteur peut être mis
// en attente (`canClaim`) : ses jobs restent en file, sans tentative consommée. Les jobs dus sont pris du plus
// ancien au plus récent, après les premiers essais des types prioritaires (`priorityKinds`), qui peuvent laisser un tour
// régulier à d'autres types (`reservedTurn`).

const BASE_RETRY_MS = 30_000;
const MAX_RETRY_MS = 15 * 60_000;
/** Attente au plus d'un job qui relève d'un retrait, quel que soit son nombre de tentatives. */
export const PROMPT_RETRY_MS = 60_000;
const DEFAULT_POLL_MS = 1_000;
const DEFAULT_MAX_ATTEMPTS = 50;

/** Délai avant la tentative suivante : double à chaque échec, plafonné. */
export function retryDelay(attempts: number): number {
  const doublings = Math.max(0, attempts - 1);
  return Math.min(BASE_RETRY_MS * 2 ** doublings, MAX_RETRY_MS);
}

function errorCodeOf(error: unknown): string {
  if (error instanceof LockmasterError) return error.code;
  return 'JOB_FAILED';
}

export class JobRunner {
  readonly #options: JobRunnerOptions;
  readonly #pollMs: number;
  readonly #maxAttempts: number;
  readonly #unlimitedRetryKinds: ReadonlySet<string>;
  readonly #stopping = new AbortController();
  #timer: NodeJS.Timeout | undefined;
  #running: Promise<void> | undefined;
  #wakeRequested = false;
  /** Jobs exécutés depuis le dernier d'un type à tour réservé (`reservedTurn`). */
  #sinceReservedTurn = 0;

  constructor(options: JobRunnerOptions) {
    this.#options = options;
    this.#pollMs = options.pollMs ?? DEFAULT_POLL_MS;
    this.#maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
    this.#unlimitedRetryKinds = new Set(options.unlimitedRetryKinds ?? []);
  }

  start(): void {
    this.#resumeInterrupted();
    this.#schedule(0);
  }

  /**
   * Jobs que l'arrêt brutal du processus a interrompus. Le premier arrêt est sans doute celui de la machine : reprise
   * immédiate. Ensuite, c'est peut-être le job qui arrête le processus (mémoire épuisée) : il attend comme après un
   * échec, pour laisser passer les autres.
   */
  #resumeInterrupted(): void {
    const { db, clock, logger, handlers } = this.#options;
    const now = clock.now().getTime();
    const interrupted = tx(db, (t) => {
      const jobs = interruptedJobs(t, Object.keys(handlers));
      return jobs.map((job) => {
        const retryAt = this.#resumeAt(job, now);
        resumeInterruptedJob(t, job, now, retryAt);
        if (retryAt === null) this.#concludeAbandoned(t, job, INTERRUPTED, now);
        return { jobId: job.id, kind: job.kind, attempts: job.attempts, retryAt };
      });
    });
    for (const job of interrupted) logger.warn({ event: 'jobs.interrupted', ...job });
  }

  #resumeAt(job: JobRecord, now: number): number | null {
    if (job.attempts <= 1) return now;
    const retryAt = this.#retryAt(job, now);
    const isPrompt = this.#options.promptResumeKinds?.includes(job.kind) ?? false;
    if (retryAt === null || !isPrompt) return retryAt;
    return Math.min(retryAt, now + PROMPT_RETRY_MS);
  }

  #concludeAbandoned(t: Tx, job: JobRecord, code: string, now: number): void {
    this.#options.onAbandoned?.[job.kind]?.(t, job, code, now);
  }

  /** Demande un passage immédiat (job ajouté). */
  notify(): void {
    if (this.#running !== undefined) {
      this.#wakeRequested = true;
      return;
    }
    this.#schedule(0);
  }

  async stop(): Promise<void> {
    this.#stopping.abort();
    clearTimeout(this.#timer);
    await this.#running;
  }

  /** Traite les jobs dus jusqu'à épuiser la file ; rend le nombre traité. */
  async drain(): Promise<number> {
    let count = 0;
    while (!this.#stopping.signal.aborted) {
      const processed = await this.#runOne();
      if (!processed) break;
      count++;
    }
    return count;
  }

  #schedule(delay: number): void {
    if (this.#stopping.signal.aborted) return;
    clearTimeout(this.#timer);
    this.#timer = setTimeout(() => {
      this.#running = this.#loop();
    }, delay);
    this.#timer.unref();
  }

  async #loop(): Promise<void> {
    try {
      await this.drain();
    } catch (error) {
      this.#options.logger.error({ event: 'jobs.loop_failed', code: errorCodeOf(error) });
    } finally {
      this.#running = undefined;
      const delay = this.#wakeRequested ? 0 : this.#pollMs;
      this.#wakeRequested = false;
      this.#schedule(delay);
    }
  }

  /** Prochaine tentative, ou null pour abandonner. Un arrêt demandé reprend le job sans attendre. */
  #retryAt(job: JobRecord, now: number): number | null {
    if (this.#stopping.signal.aborted) return now;
    const isCapped = !this.#unlimitedRetryKinds.has(job.kind);
    if (isCapped && job.attempts >= this.#maxAttempts) return null;
    return now + retryDelay(job.attempts);
  }

  /** Prochain job à exécuter : celui du tour réservé quand il est venu, sinon selon les priorités. */
  #claim(t: Tx, now: number): JobRecord | undefined {
    const { handlers, priorityKinds, promptResumeKinds, reservedTurn } = this.#options;
    const handled = Object.keys(handlers);
    if (reservedTurn !== undefined && this.#sinceReservedTurn >= reservedTurn.after) {
      const reserved = handled.filter((kind) => reservedTurn.kinds.includes(kind));
      const job = claimJob(t, reserved, now);
      if (job !== undefined) return job;
    }
    return claimJob(t, handled, now, priorityKinds, promptResumeKinds);
  }

  #countTurn({ kind }: JobRecord): void {
    const isReserved = this.#options.reservedTurn?.kinds.includes(kind) ?? false;
    this.#sinceReservedTurn = isReserved ? 0 : this.#sinceReservedTurn + 1;
  }

  async #runOne(): Promise<boolean> {
    const { db, clock, logger, handlers, canClaim } = this.#options;
    const isOnHold = canClaim !== undefined && !canClaim();
    if (isOnHold) return false;
    const claimedAt = clock.now().getTime();
    const job = tx(db, (t) => this.#claim(t, claimedAt));
    if (job === undefined) return false;
    this.#countTurn(job);
    try {
      const handler = handlers[job.kind];
      if (handler === undefined) throw new LockmasterError('JOB_UNKNOWN_KIND', `type de job inconnu : ${job.kind}`);
      await handler(job, this.#stopping.signal);
      tx(db, (t) => completeJob(t, job.id, clock.now().getTime()));
      logger.info({ event: 'jobs.succeeded', jobId: job.id, kind: job.kind, attempts: job.attempts });
    } catch (error) {
      const code = errorCodeOf(error);
      const now = clock.now().getTime();
      const retryAt = this.#retryAt(job, now);
      tx(db, (t) => {
        failJob(t, job, code, now, retryAt);
        if (retryAt === null) this.#concludeAbandoned(t, job, code, now);
      });
      logger.warn({ event: 'jobs.failed', jobId: job.id, kind: job.kind, attempts: job.attempts, code, retryAt });
    }
    return true;
  }
}
