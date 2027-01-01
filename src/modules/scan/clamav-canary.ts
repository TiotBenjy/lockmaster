import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import type { PackageFormat } from '#formats/package-format.js';
import { PACKAGE_FORMATS } from '#formats/registry.js';
import { CANARY_SAMPLES } from './canary/samples.js';
import type { CanaryFailure, CanaryState, ClamavCanaryOptions } from './clamav-canary.types.js';
import type { MalwareScanner } from './types.js';

// Canari ClamAV (SEC-14, docs/04 §2.3). Un échantillon piégé de chaque format, construit en mémoire, suit le
// chemin d'un paquet reçu : fichier brut, puis chaque flux interne décompressé par le lecteur du format, chacun
// analysé par l'antivirus du pipeline (GatedMalwareScanner, puis clamd). Le flux qui cache le fichier de test
// doit revenir FOUND ; un « OK », une erreur, un délai ou clamd injoignable mettent l'antivirus en échec :
// /readyz répond 503 et le pipeline ne prend plus de paquet, qui attend en file. Le premier passage part au
// démarrage de `serve`, après la sonde des limites ; puis toutes les canary_interval, ou dans les 30 s tant
// que le canari est en échec ou que la preuve des limites a changé (clamd redémarré, base changée) : un canari
// réussi ne vaut que pour la génération de la sonde où il est passé. Les échantillons sont de confiance (écrits ici) et minuscules : ils sont
// lus dans le fil principal, sans worker, par le même code de format que dans les workers d'analyse.

export const CANARY_RETRY_MS = 30_000;

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError || error instanceof FormatError) return error.code;
  return 'CLAMAV_CANARY_FAILED';
}

/** Analyse l'échantillon d'un format ; rend le code de l'échec, ou undefined si le flux piégé est trouvé. */
async function checkSample(
  scanner: MalwareScanner,
  format: PackageFormat,
  signal: AbortSignal,
): Promise<string | undefined> {
  const sample = CANARY_SAMPLES[format.name]();
  const source = new BufferSource(sample.bytes);
  let detected = false;
  try {
    await scanner.scan(source.stream(0, source.size, signal), signal);
    const streams = format.innerStreams(source, { limits: DEFAULT_LIMITS, signal });
    for await (const stream of streams) {
      const verdict = await scanner.scan(stream.data, signal);
      const isTrappedFound = stream.name === sample.trappedStream && verdict.status === 'found';
      if (isTrappedFound) detected = true;
    }
  } catch (error) {
    return codeOf(error);
  }
  if (!detected) return 'CLAMAV_CANARY_NOT_DETECTED';
  return undefined;
}

export class ClamavCanary {
  readonly #options: ClamavCanaryOptions;
  #state: CanaryState = 'pending';
  #passedGeneration: number | undefined;
  #passedAt = 0;
  #epoch = 0;
  #timer: NodeJS.Timeout | undefined;
  #running: Promise<void> | undefined;
  readonly #stopping = new AbortController();

  constructor(options: ClamavCanaryOptions) {
    this.#options = options;
  }

  /** Vrai seulement après un passage complet réussi, jusqu'au prochain échec ou changement de preuve des limites. */
  passed(): boolean {
    const isCurrent = this.#passedGeneration === this.#options.limits.generation();
    return this.#state === 'passed' && isCurrent;
  }

  /**
   * Époque de disponibilité : change chaque fois que le canari redevient réussi (après un échec, au premier
   * passage, après un changement de preuve), jamais sur un passage réussi de routine. Une analyse qui voit
   * l'époque changer a pu recevoir des verdicts d'un antivirus aveugle.
   */
  epoch(): number {
    return this.#epoch;
  }

  state(): CanaryState {
    return this.#state;
  }

  /** Un passage ; un appel pendant un passage en cours attend celui-ci (jamais deux en même temps). */
  run(): Promise<void> {
    if (this.#stopping.signal.aborted) return Promise.resolve();
    this.#running ??= this.#runOnce().finally(() => {
      this.#running = undefined;
    });
    return this.#running;
  }

  start(): void {
    void this.#tick();
  }

  async stop(): Promise<void> {
    this.#stopping.abort();
    clearTimeout(this.#timer);
    await this.#running;
  }

  async #tick(): Promise<void> {
    if (this.#isDue()) await this.run();
    if (this.#stopping.signal.aborted) return;
    this.#timer = setTimeout(() => void this.#tick(), CANARY_RETRY_MS);
    this.#timer.unref();
  }

  /**
   * Un passage est dû s'il n'est pas réussi pour la preuve courante, si canary_interval est écoulé, ou si
   * l'horloge a reculé depuis le dernier passage réussi (sinon le canari attendrait qu'elle rattrape l'écart).
   */
  #isDue(): boolean {
    if (!this.passed()) return true;
    const elapsed = this.#options.clock.now().getTime() - this.#passedAt;
    const clockWentBack = elapsed < 0;
    return clockWentBack || elapsed >= this.#options.intervalMs;
  }

  async #runOnce(): Promise<void> {
    const signal = this.#stopping.signal;
    try {
      await this.#options.limits.check();
    } catch {
      // La sonde journalise elle-même ses échecs ; l'antivirus refuse alors les échantillons, d'où l'échec.
    }
    const generation = this.#options.limits.generation();
    const failures: CanaryFailure[] = [];
    for (const format of Object.values(PACKAGE_FORMATS)) {
      if (signal.aborted) return;
      const code = await checkSample(this.#options.scanner, format, signal);
      if (code !== undefined) failures.push({ format: format.name, code });
    }
    if (signal.aborted) return;
    this.#conclude(failures, generation);
  }

  #conclude(failures: readonly CanaryFailure[], generation: number): void {
    const { logger } = this.#options;
    if (failures.length > 0) {
      for (const failure of failures) {
        logger.error({ event: 'clamav.canary.failed', ...failure }, 'clamav canary not detected: packages on hold');
      }
      this.#state = 'failed';
      return;
    }
    const wasPassed = this.passed();
    if (this.#state === 'failed') logger.info({ event: 'clamav.canary.recovered' }, 'clamav canary detected again');
    else if (!wasPassed) logger.info({ event: 'clamav.canary.passed' }, 'clamav canary detected');
    if (!wasPassed) this.#epoch += 1;
    this.#state = 'passed';
    this.#passedGeneration = generation;
    this.#passedAt = this.#options.clock.now().getTime();
  }
}
