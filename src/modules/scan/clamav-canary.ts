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
// démarrage de `serve`, après la sonde des limites ; puis toutes les canary_interval, ou toutes les 30 s
// tant que le canari est en échec. Les échantillons sont de confiance (écrits ici) et minuscules : ils sont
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
  #timer: NodeJS.Timeout | undefined;
  #running: Promise<void> | undefined;
  readonly #stopping = new AbortController();

  constructor(options: ClamavCanaryOptions) {
    this.#options = options;
  }

  /** Vrai seulement après un passage complet réussi, et jusqu'au prochain échec. */
  passed(): boolean {
    return this.#state === 'passed';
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
    await this.run();
    if (this.#stopping.signal.aborted) return;
    let delay = CANARY_RETRY_MS;
    if (this.passed()) delay = this.#options.intervalMs;
    this.#timer = setTimeout(() => void this.#tick(), delay);
    this.#timer.unref();
  }

  async #runOnce(): Promise<void> {
    const signal = this.#stopping.signal;
    try {
      await this.#options.limits.check();
    } catch {
      // La sonde journalise elle-même ses échecs ; l'antivirus refuse alors les échantillons, d'où l'échec.
    }
    const failures: CanaryFailure[] = [];
    for (const format of Object.values(PACKAGE_FORMATS)) {
      if (signal.aborted) return;
      const code = await checkSample(this.#options.scanner, format, signal);
      if (code !== undefined) failures.push({ format: format.name, code });
    }
    if (signal.aborted) return;
    this.#conclude(failures);
  }

  #conclude(failures: readonly CanaryFailure[]): void {
    const { logger } = this.#options;
    if (failures.length > 0) {
      for (const failure of failures) {
        logger.error({ event: 'clamav.canary.failed', ...failure }, 'clamav canary not detected: packages on hold');
      }
      this.#state = 'failed';
      return;
    }
    if (this.#state === 'failed') logger.info({ event: 'clamav.canary.recovered' }, 'clamav canary detected again');
    if (this.#state === 'pending') logger.info({ event: 'clamav.canary.passed' }, 'clamav canary detected');
    this.#state = 'passed';
  }
}
