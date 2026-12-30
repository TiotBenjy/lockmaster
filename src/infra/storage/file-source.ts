import { constants } from 'node:fs';
import { type FileHandle, open } from 'node:fs/promises';
import { LockmasterError } from '#domain/errors.js';
import { FormatError, throwIfAborted } from '#formats/common/errors.js';
import { type ByteSource, checkRange } from '#formats/common/source.js';

// Source de lecture sur un fichier (un blob stocké) : les parseurs de src/formats/ lisent un paquet par
// plages sans le charger en mémoire. Le fichier est ouvert à chaque lecture, sans suivre de lien
// (O_NOFOLLOW), et sa taille est celle connue à l'écriture du blob : un fichier plus court lève
// FORMAT_TRUNCATED, jamais une lecture partielle silencieuse.

const CHUNK_BYTES = 64 * 1024;

/** Ouvre le blob ; absent ou remplacé par un lien (supprimé entre-temps) : BLOB_NOT_FOUND, comme FsBlobs.read. */
async function openNoFollow(path: string): Promise<FileHandle> {
  try {
    return await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ELOOP') throw new LockmasterError('BLOB_NOT_FOUND', 'blob absent');
    throw error;
  }
}

/** Lit exactement `length` octets à `position`, ou lève FORMAT_TRUNCATED. */
async function readExactly(handle: FileHandle, position: number, length: number): Promise<Uint8Array> {
  const buffer = new Uint8Array(length);
  let filled = 0;
  while (filled < length) {
    const { bytesRead } = await handle.read(buffer, filled, length - filled, position + filled);
    if (bytesRead === 0) throw new FormatError('FORMAT_TRUNCATED', 'fichier plus court que la taille annoncée');
    filled += bytesRead;
  }
  return buffer;
}

export class FileByteSource implements ByteSource {
  readonly size: number;
  readonly #path: string;

  constructor(path: string, size: number) {
    this.#path = path;
    this.size = size;
  }

  async read(offset: number, length: number, signal?: AbortSignal): Promise<Uint8Array> {
    throwIfAborted(signal);
    checkRange(this.size, offset, length);
    if (length === 0) return new Uint8Array(0);
    const handle = await openNoFollow(this.#path);
    try {
      return await readExactly(handle, offset, length);
    } finally {
      await handle.close();
    }
  }

  async *stream(offset: number, length: number, signal?: AbortSignal): AsyncGenerator<Uint8Array> {
    checkRange(this.size, offset, length);
    throwIfAborted(signal);
    if (length === 0) return;
    const handle = await openNoFollow(this.#path);
    try {
      const end = offset + length;
      for (let position = offset; position < end; position += CHUNK_BYTES) {
        throwIfAborted(signal);
        yield await readExactly(handle, position, Math.min(CHUNK_BYTES, end - position));
      }
    } finally {
      await handle.close();
    }
  }
}
