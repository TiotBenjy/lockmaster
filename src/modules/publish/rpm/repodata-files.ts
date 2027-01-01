import { createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createGzip } from 'node:zlib';
import { rpmFilelistsXml, rpmOtherXml, rpmPrimaryXml } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { repodataFileName } from '#formats/rpm/repomd.js';
import type { RepomdFile } from '#formats/rpm/repomd.types.js';
import type { RepodataFiles } from './types.js';

// primary, filelists et other compressés (docs/03 §3.3). Le XML d'un grand canal peut peser des centaines de Mo,
// donc il est haché et compressé morceau par morceau, et seul le résultat compressé est gardé. zlib travaille hors
// du fil principal, qui reprend la main entre deux morceaux.
// gzip seulement : le signataire n'accepte que ces trois fichiers (src/formats/rpm/repomd.ts).

async function compressedDocument(
  chunks: Iterable<string>,
  timestamp: number,
): Promise<{ data: Uint8Array; file: RepomdFile }> {
  const openHash = createHash('sha256');
  let openSize = 0;
  function* measured(): Generator<Uint8Array> {
    for (const chunk of chunks) {
      const bytes = Buffer.from(chunk, 'utf8');
      openHash.update(bytes);
      openSize += bytes.length;
      yield bytes;
    }
  }
  const parts: Uint8Array[] = [];
  // zlib n'écrit ni nom ni date dans l'en-tête gzip : mêmes paquets, mêmes octets.
  await pipeline(Readable.from(measured(), { objectMode: false }), createGzip(), async (compressed) => {
    for await (const part of compressed) parts.push(part);
  });
  const data = Buffer.concat(parts);
  const sha256 = createHash('sha256').update(data).digest('hex');
  return { data, file: { sha256, size: data.length, openSha256: openHash.digest('hex'), openSize, timestamp } };
}

/** `timestamp` : secondes depuis l'époque Unix, écrites dans repomd.xml seulement. */
export async function buildRepodataFiles(
  entries: readonly RpmRepodataEntry[],
  timestamp: number,
): Promise<RepodataFiles> {
  const primary = await compressedDocument(rpmPrimaryXml(entries), timestamp);
  const filelists = await compressedDocument(rpmFilelistsXml(entries), timestamp);
  const other = await compressedDocument(rpmOtherXml(entries), timestamp);
  const files = new Map([
    [repodataFileName('primary', primary.file.sha256), primary.data],
    [repodataFileName('filelists', filelists.file.sha256), filelists.data],
    [repodataFileName('other', other.file.sha256), other.data],
  ]);
  return { files, data: { primary: primary.file, filelists: filelists.file, other: other.file } };
}
