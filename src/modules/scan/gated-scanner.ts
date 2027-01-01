import { LockmasterError } from '#domain/errors.js';
import type { ClamdLimitsGate } from './clamd-probe.types.js';
import type { MalwareScanner, MalwareVerdict, SignatureVersion } from './types.js';

// Antivirus du pipeline borné par la sonde des limites de clamd (docs/04 §2.3). La sonde ne prouve le
// comportement de clamd que jusqu'à la taille qu'elle a éprouvée : un flux plus long est refusé
// (CLAMAV_STREAM_TOO_LARGE, paquet en error), même si clamd l'accepterait et répondrait « OK » sans l'avoir
// lu en entier. clamd injoignable : la preuve tombe, une nouvelle sonde est demandée.

function tooLarge(): LockmasterError {
  return new LockmasterError('CLAMAV_STREAM_TOO_LARGE', 'flux plus long que la taille éprouvée par la sonde de clamd');
}

export class GatedMalwareScanner implements MalwareScanner {
  readonly #scanner: MalwareScanner;
  readonly #gate: ClamdLimitsGate;

  constructor(scanner: MalwareScanner, gate: ClamdLimitsGate) {
    this.#scanner = scanner;
    this.#gate = gate;
  }

  async scan(data: AsyncIterable<Uint8Array>, signal?: AbortSignal): Promise<MalwareVerdict> {
    const limit = this.#gate.verifiedStreamBytes();
    if (limit <= 0) {
      throw new LockmasterError('CLAMAV_LIMITS_UNVERIFIED', 'limites de clamd non vérifiées : analyse refusée');
    }
    const bounded = { exceeded: false };
    let verdict: MalwareVerdict;
    try {
      verdict = await this.#scanner.scan(boundedStream(data, limit, bounded), signal);
    } catch (error) {
      if (bounded.exceeded) throw tooLarge();
      const isUnavailable = error instanceof LockmasterError && error.code === 'CLAMAV_UNAVAILABLE';
      if (isUnavailable) this.#gate.invalidate();
      throw error;
    }
    if (bounded.exceeded) throw tooLarge();
    return verdict;
  }

  health(signal?: AbortSignal): Promise<void> {
    return this.#scanner.health(signal);
  }

  signatureVersion(signal?: AbortSignal): Promise<SignatureVersion> {
    return this.#scanner.signatureVersion(signal);
  }
}

/** Rend le flux tant qu'il tient dans `limit` octets ; au-delà, le signale et s'interrompt sans rien rendre de plus. */
async function* boundedStream(
  data: AsyncIterable<Uint8Array>,
  limit: number,
  bounded: { exceeded: boolean },
): AsyncGenerator<Uint8Array> {
  let total = 0;
  for await (const chunk of data) {
    total += chunk.length;
    if (total > limit) {
      bounded.exceeded = true;
      throw tooLarge();
    }
    yield chunk;
  }
}
