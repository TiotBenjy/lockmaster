// Lecture en flux des en-têtes d'une archive tar de fichiers installés (data.tar d'un .deb, membre de
// données d'un .apk), pendant que ses octets passent vers l'antivirus (docs/03 §2.1, SEC-01, SEC-02) :
// seuls les en-têtes (512 octets) et les en-têtes étendus (bornés) sont gardés en mémoire, le contenu
// des fichiers est sauté. Mêmes règles d'en-tête que le lecteur en mémoire (tar-header.ts) ; après la
// fin d'archive, seuls des zéros sont admis (aucune entrée cachée pour un autre lecteur).

import { FormatError } from './errors.js';
import {
  applyExtended,
  BLOCK,
  isExtended,
  isZeroBlock,
  NO_PENDING,
  readHeader,
  resolveHeader,
  tarInvalid,
} from './tar-header.js';
import type { ExtendedOptions, TarPending } from './tar-header.types.js';
import type { TarStreamOptions } from './tar-stream.types.js';

type Mode = 'header' | 'extended' | 'skip' | 'end';

/** Rembourrage d'une entrée de `size` octets jusqu'au bloc suivant. */
function paddedSize(size: number): number {
  return Math.ceil(size / BLOCK) * BLOCK;
}

export class TarStreamScanner {
  readonly #options: TarStreamOptions;
  readonly #extendedOptions: ExtendedOptions;
  readonly #header = new Uint8Array(BLOCK);
  #headerFill = 0;
  #mode: Mode = 'header';
  /** Octets restant à sauter (contenu et rembourrage d'une entrée). */
  #skip = 0;
  #extended = new Uint8Array(0);
  #extendedFill = 0;
  #extendedType = '';
  #pending: TarPending = NO_PENDING;
  #entries = 0;
  /** En-têtes étendus, pax globaux compris : bornés comme les entrées (coût de lecture). */
  #extendedHeaders = 0;
  /** Position dans l'archive (messages d'erreur). */
  #offset = 0;
  #zeroBytes = 0;

  constructor(options: TarStreamOptions) {
    this.#options = options;
    this.#extendedOptions = { maxExtendedHeaderBytes: options.maxExtendedHeaderBytes, pax: options.pax };
  }

  push(chunk: Uint8Array): void {
    let position = 0;
    while (position < chunk.length) {
      const rest = chunk.subarray(position);
      const consumed = this.#consume(rest);
      position += consumed;
      this.#offset += consumed;
    }
  }

  /** Fin du flux : l'archive doit être terminée proprement. */
  end(): void {
    if (this.#mode === 'end') {
      if (this.#options.requireEndMarker && this.#zeroBytes < 2 * BLOCK) {
        throw new FormatError('FORMAT_TRUNCATED', 'tar : fin d archive incomplète');
      }
      return;
    }
    const atBoundary = this.#mode === 'header' && this.#headerFill === 0 && this.#pending.kinds.size === 0;
    if (atBoundary && !this.#options.requireEndMarker) return;
    throw new FormatError('FORMAT_TRUNCATED', `tar : archive tronquée à ${this.#offset}`);
  }

  #consume(bytes: Uint8Array): number {
    if (this.#mode === 'header') return this.#fillHeader(bytes);
    if (this.#mode === 'extended') return this.#fillExtended(bytes);
    if (this.#mode === 'skip') return this.#skipBytes(bytes);
    return this.#checkTrailingZeros(bytes);
  }

  #fillHeader(bytes: Uint8Array): number {
    const count = Math.min(BLOCK - this.#headerFill, bytes.length);
    this.#header.set(bytes.subarray(0, count), this.#headerFill);
    this.#headerFill += count;
    if (this.#headerFill === BLOCK) {
      this.#headerFill = 0;
      this.#processHeader(this.#offset + count - BLOCK);
    }
    return count;
  }

  #processHeader(headerOffset: number): void {
    if (isZeroBlock(this.#header)) {
      if (this.#pending.kinds.size > 0) throw tarInvalid(headerOffset, 'en-tête étendu sans entrée');
      this.#mode = 'end';
      this.#zeroBytes = BLOCK;
      return;
    }
    const raw = readHeader(this.#header, headerOffset);
    if (isExtended(raw.typeflag)) {
      this.#extendedHeaders += 1;
      if (this.#extendedHeaders > this.#options.maxEntries) {
        throw new FormatError('FORMAT_LIMIT_EXCEEDED', `tar : plus de ${this.#options.maxEntries} en-têtes étendus`);
      }
      if (raw.size > this.#options.maxExtendedHeaderBytes) {
        throw new FormatError('FORMAT_LIMIT_EXCEEDED', 'tar : en-tête étendu trop grand');
      }
      this.#extended = new Uint8Array(raw.size);
      this.#extendedFill = 0;
      this.#extendedType = raw.typeflag;
      this.#skip = paddedSize(raw.size) - raw.size;
      this.#mode = 'extended';
      if (raw.size === 0) this.#finishExtended(headerOffset);
      return;
    }
    this.#entries += 1;
    if (this.#entries > this.#options.maxEntries) {
      throw new FormatError('FORMAT_LIMIT_EXCEEDED', `tar : plus de ${this.#options.maxEntries} entrées`);
    }
    this.#options.onEntry(resolveHeader(raw, this.#pending));
    this.#pending = NO_PENDING;
    this.#skip = paddedSize(raw.size);
    this.#mode = this.#skip > 0 ? 'skip' : 'header';
  }

  #fillExtended(bytes: Uint8Array): number {
    const count = Math.min(this.#extended.length - this.#extendedFill, bytes.length);
    this.#extended.set(bytes.subarray(0, count), this.#extendedFill);
    this.#extendedFill += count;
    if (this.#extendedFill === this.#extended.length) this.#finishExtended(this.#offset + count);
    return count;
  }

  #finishExtended(offset: number): void {
    this.#pending = applyExtended(this.#pending, this.#extendedType, this.#extended, this.#extendedOptions, offset);
    this.#extended = new Uint8Array(0);
    this.#mode = this.#skip > 0 ? 'skip' : 'header';
  }

  #skipBytes(bytes: Uint8Array): number {
    const count = Math.min(this.#skip, bytes.length);
    this.#skip -= count;
    if (this.#skip === 0) this.#mode = 'header';
    return count;
  }

  #checkTrailingZeros(bytes: Uint8Array): number {
    if (!isZeroBlock(bytes)) throw tarInvalid(this.#offset, "données après la fin de l'archive");
    this.#zeroBytes += bytes.length;
    return bytes.length;
  }
}

/**
 * Laisse passer les octets d'une archive tar en relevant ses entrées : une erreur de structure interrompt
 * le flux, donc l'analyse antivirale qui le consomme (fail closed).
 */
export async function* scanTarStream(
  data: AsyncIterable<Uint8Array>,
  options: TarStreamOptions,
): AsyncGenerator<Uint8Array> {
  const scanner = new TarStreamScanner(options);
  for await (const chunk of data) {
    scanner.push(chunk);
    yield chunk;
  }
  scanner.end();
}
