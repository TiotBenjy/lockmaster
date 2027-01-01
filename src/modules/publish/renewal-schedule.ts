import { errorCode, errorKind } from './push.js';
import { checkRenewals } from './renewal.js';
import type { RenewalScheduleOptions } from './renewal.types.js';

// Planification du renouvellement : au démarrage (un serveur éteint plusieurs jours rattrape son retard), puis
// toutes les heures. La plus courte validité est d'un jour : il reste alors 12 h après la mi-validité.

export const RENEWAL_CHECK_INTERVAL_MS = 3_600_000;

export class RenewalSchedule {
  readonly #options: RenewalScheduleOptions;
  readonly #stopping = new AbortController();
  #timer: NodeJS.Timeout | undefined;
  #isRunning = false;

  constructor(options: RenewalScheduleOptions) {
    this.#options = options;
  }

  start(): void {
    this.#timer = setInterval(() => void this.#run(), RENEWAL_CHECK_INTERVAL_MS);
    this.#timer.unref();
    void this.#run();
  }

  /** Un contrôle en cours s'arrête sans plus toucher à la base. */
  stop(): void {
    this.#stopping.abort();
    clearInterval(this.#timer);
  }

  async #run(): Promise<void> {
    if (this.#isRunning) return;
    this.#isRunning = true;
    const { publish, newId, notifyJobs } = this.#options;
    try {
      const count = await checkRenewals(publish, newId, this.#stopping.signal);
      if (count > 0) notifyJobs();
    } catch (error) {
      const code = errorCode(error, 'PUBLISH_RENEWAL_CHECK_FAILED');
      publish.logger.error({ event: 'publish.renewal.check_failed', code, ...errorKind(error) });
    } finally {
      this.#isRunning = false;
    }
  }
}
