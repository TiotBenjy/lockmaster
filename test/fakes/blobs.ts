import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import { DigestAccumulator } from '#formats/common/digests.js';
import { FormatError } from '#formats/common/errors.js';
import { BufferSource, type ByteSource } from '#formats/common/source.js';
import { assertMaxBytes } from '#storage/limits.js';
import { assertSha256 } from '#storage/paths.js';
import type { BlobFiles, BlobRemover, BlobStore, BlobWriteOptions, BlobWriter, StoredBlob } from '#storage/types.js';

/** Source en mémoire qui annonce la taille connue à l'écriture, comme la source sur fichier. */
export class SizedSource implements ByteSource {
  readonly size: number;
  readonly #inner: BufferSource;

  constructor(content: Uint8Array, size: number) {
    this.size = size;
    this.#inner = new BufferSource(content);
  }

  read(offset: number, length: number, signal?: AbortSignal): Promise<Uint8Array> {
    if (offset + length > this.#inner.size && offset + length <= this.size) {
      return Promise.reject(new FormatError('FORMAT_TRUNCATED', 'contenu plus court que la taille annoncée'));
    }
    return this.#inner.read(offset, length, signal);
  }

  stream(offset: number, length: number, signal?: AbortSignal): AsyncIterable<Uint8Array> {
    return this.#inner.stream(offset, length, signal);
  }
}

/**
 * Blobs en mémoire, mêmes règles que le stockage sur disque (suite blob-store.contract.ts). `filePath`
 * recopie le blob dans un dossier temporaire, pour les workers d'analyse qui lisent un fichier.
 */
export class MemoryBlobs implements BlobStore, BlobWriter, BlobRemover, BlobFiles {
  readonly #blobs = new Map<string, Uint8Array>();
  #filesDir: string | undefined;

  filePath(sha256: string): string {
    const content = this.#blobs.get(assertSha256(sha256));
    if (!content) throw new LockmasterError('BLOB_NOT_FOUND', 'blob absent');
    this.#filesDir ??= mkdtempSync(join(tmpdir(), 'lockmaster-memory-blobs-'));
    const path = join(this.#filesDir, sha256);
    writeFileSync(path, content);
    return path;
  }

  source(sha256: string, size: number): ByteSource {
    const content = this.#blobs.get(assertSha256(sha256));
    if (!content) throw new LockmasterError('BLOB_NOT_FOUND', 'blob absent');
    return new SizedSource(content, size);
  }

  async remove(sha256: string): Promise<void> {
    this.#blobs.delete(assertSha256(sha256));
  }

  /** Change un octet d'un blob en place, comme le ferait un disque défaillant ou un intrus. */
  corrupt(sha256: string, offset: number): void {
    const content = this.#blobs.get(assertSha256(sha256));
    if (content === undefined || offset >= content.length) throw new Error('octet absent du blob');
    content[offset] = (content[offset] ?? 0) ^ 1;
  }

  /** Nombre de blobs présents : un échec ne doit en laisser aucun de plus. */
  count(): number {
    return this.#blobs.size;
  }

  async has(sha256: string): Promise<boolean> {
    return this.#blobs.has(assertSha256(sha256));
  }

  async *read(sha256: string): AsyncIterable<Uint8Array> {
    const content = this.#blobs.get(assertSha256(sha256));
    if (!content) throw new LockmasterError('BLOB_NOT_FOUND', 'blob absent');
    yield content;
  }

  async write(source: AsyncIterable<Uint8Array>, options: BlobWriteOptions): Promise<StoredBlob> {
    assertMaxBytes(options.maxBytes);
    if (options.expectedSha256 !== undefined) assertSha256(options.expectedSha256);
    const aborted = () => new LockmasterError('BLOB_ABORTED', 'écriture annulée');
    if (options.signal?.aborted) throw aborted();
    const accumulator = new DigestAccumulator();
    const parts: Uint8Array[] = [];
    for await (const chunk of source) {
      if (options.signal?.aborted) throw aborted();
      if (accumulator.size + chunk.length > options.maxBytes) {
        throw new LockmasterError('BLOB_TOO_LARGE', 'blob trop gros');
      }
      accumulator.update(chunk);
      parts.push(Uint8Array.from(chunk));
    }
    if (accumulator.size === 0) throw new LockmasterError('BLOB_EMPTY', 'blob vide');
    const digests = { ...accumulator.finish(), size: accumulator.size };
    if (options.expectedSha256 !== undefined && options.expectedSha256 !== digests.sha256) {
      throw new LockmasterError('BLOB_HASH_MISMATCH', 'sha256 différent de celui annoncé');
    }
    const created = !this.#blobs.has(digests.sha256);
    if (created) this.#blobs.set(digests.sha256, new Uint8Array(Buffer.concat(parts)));
    return { ...digests, created };
  }
}
