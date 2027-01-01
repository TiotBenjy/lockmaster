import type { IdentityService } from './identity.types.js';
import type { RequestSweepOptions } from './request-sweep.types.js';

// Balayage des demandes à 4 yeux dans `serve` (SEC-18) : clôt les demandes expirées et applique celles du seul
// administrateur, 24 heures après leur dépôt. Tant que l'instance n'a qu'un administrateur, le journal le rappelle
// au démarrage puis chaque jour ; l'état s'interroge aussi par l'API (GET /access-requests).

const SWEEP_INTERVAL_MS = 60_000;
const REMINDER_EVERY_SWEEPS = (24 * 3600 * 1000) / SWEEP_INTERVAL_MS;

export class RequestSweep {
  readonly #identity: Pick<IdentityService, 'settle' | 'listRequests'>;
  readonly #logger: RequestSweepOptions['logger'];
  #timer: NodeJS.Timeout | undefined;
  #sweeps = 0;

  constructor({ identity, logger }: RequestSweepOptions) {
    this.#identity = identity;
    this.#logger = logger;
  }

  start(): void {
    this.#sweep();
    this.#timer = setInterval(() => this.#sweep(), SWEEP_INTERVAL_MS);
    this.#timer.unref();
  }

  stop(): void {
    clearInterval(this.#timer);
  }

  #sweep(): void {
    const isReminderDue = this.#sweeps % REMINDER_EVERY_SWEEPS === 0;
    this.#sweeps += 1;
    try {
      this.#identity.settle();
      if (isReminderDue) this.#remindSoleAdministrator();
    } catch (error) {
      this.#logger.error({ event: 'access.sweep_failed', err: error }, 'access requests not settled');
    }
  }

  #remindSoleAdministrator(): void {
    const { soleAdministrator, items } = this.#identity.listRequests('pending');
    if (!soleAdministrator) return;
    this.#logger.warn(
      { event: 'access.sole_administrator', pendingRequests: items.length },
      'single administrator: access changes apply after a delay, without a second approval',
    );
  }
}
