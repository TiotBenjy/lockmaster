import { LockmasterError } from '#domain/errors.js';
import type { Clock } from '#domain/ports.js';
import type { Logger } from '#log';
import { probeClamdLimits } from './clamd-probe.js';
import type {
  ClamavHealthOptions,
  ClamavHealthState,
  ClamdLimitsGate,
  ClamdLimitsResult,
} from './clamd-probe.types.js';
import type { MalwareScanner } from './types.js';

// Surveillance de clamav pour `serve` (docs/04 §2.3) : la sonde des limites passe au démarrage, puis une
// fois par jour, et à chaque changement de version de clamd ou de sa base (zVERSION) ; tant qu'elle n'a pas
// réussi, /readyz est en échec et aucun paquet ne passe l'antivirus (fail closed), et elle est retentée.
// clamd injoignable (redémarré, peut-être avec une autre configuration) : la preuve tombe jusqu'à la sonde
// suivante. L'âge des signatures est relu à chaque intervalle : au-delà de max_signature_age, état dégradé
// journalisé (`clamav.signatures_stale`). Chaque nouvelle preuve, ou sa perte, change de génération : un canari
// réussi ne vaut que pour la génération où il est passé (SEC-14).

const DAY_MS = 24 * 3600 * 1000;
const RETRY_MS = 30 * 1000;
const UNVERIFIED: ClamdLimitsResult = { status: 'unverified', probedBytes: 0 };

export class ClamavHealth implements ClamdLimitsGate {
  readonly #scanner: MalwareScanner;
  readonly #options: ClamavHealthOptions;
  readonly #clock: Clock;
  readonly #logger: Logger;
  #limits: ClamdLimitsResult = UNVERIFIED;
  #limitsCheckedAt = 0;
  #version: string | undefined;
  #generation = 0;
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

  verifiedStreamBytes(): number {
    if (!this.limitsVerified()) return 0;
    return this.#limits.probedBytes;
  }

  invalidate(): void {
    if (this.#limits.status === 'verified') {
      this.#logger.warn({ event: 'clamav.limits_invalidated' }, 'clamd unreachable: limits to be probed again');
    }
    this.#setLimits(UNVERIFIED);
    this.#scheduleRetry();
  }

  /** Change à chaque résultat de sonde et à chaque perte de la preuve (clamd injoignable, redémarré, base changée). */
  generation(): number {
    return this.#generation;
  }

  state(): ClamavHealthState {
    return { limits: this.#limits.status, signaturesStale: this.#signaturesStale };
  }

  /** Un passage : version des signatures, puis sonde si elle n'a pas réussi, date d'un jour, ou clamd a changé. */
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
    const versionChanged = await this.#checkSignatures();
    const now = this.#clock.now().getTime();
    const isProbeDue = this.#limits.status !== 'verified' || versionChanged || now - this.#limitsCheckedAt >= DAY_MS;
    if (!isProbeDue) return;
    const result = await probeClamdLimits(this.#scanner, this.#options, this.#stopping.signal);
    if (this.#stopping.signal.aborted) return;
    this.#setLimits(result);
    this.#limitsCheckedAt = now;
    const { status, probedBytes, probe, code } = result;
    const event = { event: 'clamav.limits', status, probedBytes, probe, code };
    if (status === 'verified') this.#logger.info(event, 'clamd limits verified');
    else this.#logger.error(event, 'clamd limits not verified: malware scans refused');
    // clamd injoignable (démarrage plus lent que l'application, redémarrage) : nouvel essai sans attendre
    // l'intervalle complet, l'application restant non prête jusque-là.
    if (status === 'unverified') this.#scheduleRetry();
  }

  #setLimits(result: ClamdLimitsResult): void {
    this.#limits = result;
    this.#generation += 1;
  }

  #scheduleRetry(): void {
    const retry = setTimeout(() => void this.check(), RETRY_MS);
    retry.unref();
  }

  /** Relit la version ; vrai si clamd ou sa base a changé depuis la relecture précédente. */
  async #checkSignatures(): Promise<boolean> {
    let changed = false;
    try {
      const version = await this.#scanner.signatureVersion(this.#stopping.signal);
      const key = `${version.engine}/${version.databaseVersion}`;
      changed = this.#version !== undefined && this.#version !== key;
      this.#version = key;
      const age = this.#clock.now().getTime() - version.databaseDate.getTime();
      this.#signaturesStale = age > this.#options.maxSignatureAgeMs;
    } catch (error) {
      this.#signaturesStale = true;
      const isUnavailable = error instanceof LockmasterError && error.code === 'CLAMAV_UNAVAILABLE';
      if (isUnavailable) this.#setLimits(UNVERIFIED);
    }
    if (this.#signaturesStale) {
      this.#logger.warn({ event: 'clamav.signatures_stale' }, 'clamav signatures too old or unreadable');
    }
    return changed;
  }
}
