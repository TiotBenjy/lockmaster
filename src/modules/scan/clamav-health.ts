import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import { probeClamdLimits } from './clamd-probe.js';
import type { ClamavHealthOptions, ClamavHealthState, ClamdLimitsResult } from './clamd-probe.types.js';
import type { MalwareScanner } from './types.js';

// Surveillance de clamav pour `serve` (docs/04 §2.3) : la sonde des limites passe au démarrage, puis une
// fois par jour ; tant qu'elle n'a pas réussi, /readyz est en échec et aucun paquet ne passe l'antivirus
// (fail closed), et elle est retentée à chaque intervalle. L'âge des signatures (zVERSION) est relu à chaque
// intervalle : au-delà de max_signature_age, état dégradé journalisé (`clamav.signatures_stale`).

const DAY_MS = 24 * 3600 * 1000;
const RETRY_MS = 30 * 1000;

export class ClamavHealth {
  readonly #scanner: MalwareScanner;
  readonly #options: ClamavHealthOptions;
  readonly #clock: Clock;
  readonly #logger: Logger;
  #limits: ClamdLimitsResult = { status: 'unverified', probedBytes: 0 };
  #limitsCheckedAt = 0;
  #signaturesStale = true;
  #timer: NodeJS.Timeout | undefined;
  #running: Promise<void> | undefined;
  readonly #stopping = new AbortController();

  constructor(scanner: MalwareScanner, options: ClamavHealthOptions, clock: Clock, logger: Logger) {
    this.#scanner = scanner;
    this.#options = options;
    this.#clock = clock;
    this.#logger = logger;
  }

  /** Vrai seulement après une sonde réussie : la seule voie vers un verdict « propre ». */
  limitsVerified(): boolean {
    return this.#limits.status === 'verified';
  }

  state(): ClamavHealthState {
    return { limits: this.#limits.status, signaturesStale: this.#signaturesStale };
  }

  /** Un passage : version des signatures, puis sonde si elle n'a pas réussi ou date de plus d'un jour. */
  check(): Promise<void> {
    if (this.#stopping.signal.aborted) return Promise.resolve();
    this.#running ??= this.#checkOnce().finally(() => {
      this.#running = undefined;
    });
    return this.#running;
  }

  start(): void {
    void this.check();
    this.#timer = setInterval(() => void this.check(), this.#options.checkIntervalMs);
    this.#timer.unref();
  }

  async stop(): Promise<void> {
    clearInterval(this.#timer);
    this.#stopping.abort();
    await this.#running;
  }

  async #checkOnce(): Promise<void> {
    await this.#checkSignatures();
    const now = this.#clock.now().getTime();
    const isProbeDue = this.#limits.status !== 'verified' || now - this.#limitsCheckedAt >= DAY_MS;
    if (!isProbeDue) return;
    const result = await probeClamdLimits(this.#scanner, this.#options.maxStreamBytes, this.#stopping.signal);
    if (this.#stopping.signal.aborted) return;
    this.#limits = result;
    this.#limitsCheckedAt = now;
    const event = { event: 'clamav.limits', status: result.status, probedBytes: result.probedBytes, code: result.code };
    if (result.status === 'verified') this.#logger.info(event, 'clamd limits verified');
    else this.#logger.error(event, 'clamd limits not verified: malware scans refused');
    // clamd injoignable (démarrage plus lent que l'application, redémarrage) : nouvel essai sans attendre
    // l'intervalle complet, l'application restant non prête jusque-là.
    if (result.status === 'unverified') this.#scheduleRetry();
  }

  #scheduleRetry(): void {
    const retry = setTimeout(() => void this.check(), RETRY_MS);
    retry.unref();
  }

  async #checkSignatures(): Promise<void> {
    try {
      const version = await this.#scanner.signatureVersion(this.#stopping.signal);
      const age = this.#clock.now().getTime() - version.databaseDate.getTime();
      this.#signaturesStale = age > this.#options.maxSignatureAgeMs;
    } catch {
      this.#signaturesStale = true;
    }
    if (this.#signaturesStale) {
      this.#logger.warn({ event: 'clamav.signatures_stale' }, 'clamav signatures too old or unreadable');
    }
  }
}
