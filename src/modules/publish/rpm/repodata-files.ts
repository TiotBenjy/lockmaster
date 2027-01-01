import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { finished } from 'node:stream/promises';
import { createGzip } from 'node:zlib';
import { repodataClosing, repodataOpening } from '#formats/rpm/repodata.js';
import { repodataFileName } from '#formats/rpm/repomd.js';
import type { RepomdDataType, RepomdFile } from '#formats/rpm/repomd.types.js';
import type { RepodataFiles } from './types.js';

// primary, filelists et other compressés (docs/03 §3.3). Le XML d'un grand canal peut peser des Go, donc il est
// haché et compressé morceau par morceau, et seul le résultat compressé est gardé. zlib travaille hors du fil
// principal.
// gzip seulement : le signataire n'accepte que ces trois fichiers (src/formats/rpm/repomd.ts).

export const REPODATA_TYPES: readonly RepomdDataType[] = ['primary', 'filelists', 'other'];

/** Un fichier compressé au fil de l'eau. */
class CompressedFile {
  // zlib n'écrit ni nom ni date dans l'en-tête gzip : mêmes paquets, mêmes octets.
  readonly #gzip = createGzip();
  readonly #openHash = createHash('sha256');
  readonly #hash = createHash('sha256');
  #parts: Uint8Array[] = [];
  #openSize = 0;

  constructor() {
    // Haché ici, par petits morceaux : des centaines de Mo d'un coup tiendraient le fil principal.
    this.#gzip.on('data', (part: Uint8Array) => {
      this.#hash.update(part);
      this.#parts.push(part);
    });
  }

  /** Attend que zlib ait absorbé ce qui précède : sinon, le XML en attente s'accumulerait en mémoire. */
  async write(bytes: Uint8Array): Promise<void> {
    this.#openHash.update(bytes);
    this.#openSize += bytes.length;
    if (!this.#gzip.write(bytes)) await once(this.#gzip, 'drain');
  }

  async close(timestamp: number): Promise<{ data: Uint8Array; file: RepomdFile }> {
    this.#gzip.end();
    await finished(this.#gzip);
    const data = Buffer.concat(this.#parts);
    // Un index existe sinon deux fois en mémoire jusqu'à la fin de tous les autres.
    this.#parts = [];
    const sha256 = this.#hash.digest('hex');
    const openSha256 = this.#openHash.digest('hex');
    return { data, file: { sha256, size: data.length, openSha256, openSize: this.#openSize, timestamp } };
  }

  destroy(): void {
    this.#gzip.destroy();
  }
}

/** Les trois fichiers d'un même ensemble de `count` paquets, que l'appelant écrit dans l'ordre du document. */
export class RepodataWriter {
  readonly #count: number;
  readonly #files: Readonly<Record<RepomdDataType, CompressedFile>> = {
    primary: new CompressedFile(),
    filelists: new CompressedFile(),
    other: new CompressedFile(),
  };

  constructor(count: number) {
    this.#count = count;
  }

  async open(): Promise<void> {
    for (const type of REPODATA_TYPES) await this.write(type, Buffer.from(repodataOpening(type, this.#count)));
  }

  write(type: RepomdDataType, bytes: Uint8Array): Promise<void> {
    return this.#files[type].write(bytes);
  }

  /** `timestamp` : secondes depuis l'époque Unix, écrites dans repomd.xml seulement. */
  async close(timestamp: number): Promise<RepodataFiles> {
    for (const type of REPODATA_TYPES) await this.write(type, Buffer.from(repodataClosing(type)));
    const primary = await this.#files.primary.close(timestamp);
    const filelists = await this.#files.filelists.close(timestamp);
    const other = await this.#files.other.close(timestamp);
    const files = new Map([
      [repodataFileName('primary', primary.file.sha256), primary.data],
      [repodataFileName('filelists', filelists.file.sha256), filelists.data],
      [repodataFileName('other', other.file.sha256), other.data],
    ]);
    return { files, data: { primary: primary.file, filelists: filelists.file, other: other.file } };
  }

  /** Abandonne l'écriture et libère zlib. Sans effet après `close`. */
  destroy(): void {
    for (const type of REPODATA_TYPES) this.#files[type].destroy();
  }
}
