// Format .rpm : lecture complète (lead, signature, en-tête principal, métadonnées, empreintes dont
// celles du payload stocké) et flux internes pour l'antivirus (SEC-01) : l'en-tête, qui contient les
// scriptlets, puis le payload cpio décompressé, dont les empreintes sont vérifiées à la fin du flux. Le
// payload n'est jamais extrait.

import { createHash } from 'node:crypto';
import type { ParsedPackage } from '#domain/package.js';
import { type Compression, decompress } from '../common/decompress.js';
import { computeDigestsWithTail } from '../common/digests.js';
import { FormatError } from '../common/errors.js';
import { decompressionBudget } from '../common/limits.js';
import type { ByteSource } from '../common/source.js';
import type { InnerStream, PackageFormat, ParseOptions } from '../package-format.js';
import { readRpmIndex } from './index-data.js';
import { rpmInventory } from './inventory.js';
import { type RpmLayout, readRpmLayout } from './layout.js';
import { readRpmMetadata } from './metadata.js';
import { checkedPayload, observed, PayloadDigestCheck, readPayloadDigests } from './payload-digests.js';
import { compareRpmEvr } from './version.js';

export async function parseRpm(source: ByteSource, options: ParseOptions): Promise<ParsedPackage> {
  return parseRpmLayout(source, await readRpmLayout(source, options), options);
}

/**
 * Métadonnées de l'en-tête déjà lu, et empreintes de tout le fichier en une lecture, qui doit y retrouver ce même
 * en-tête. `onSignedRange` reçoit les octets de l'en-tête principal et du payload stocké.
 */
export async function parseRpmLayout(
  source: ByteSource,
  layout: RpmLayout,
  options: ParseOptions,
  onSignedRange?: (chunk: Uint8Array) => void,
): Promise<ParsedPackage> {
  const { compression: _compression, ...metadata } = readRpmMetadata(layout.header, options.limits);
  const payload = new PayloadDigestCheck(readPayloadDigests(layout.header), 'stored');
  const header = createHash('sha256');
  let headerLeft = layout.header.byteLength;
  const { digests } = await computeDigestsWithTail(source, layout.headerStart, options.signal, (chunk) => {
    const headerPart = chunk.subarray(0, headerLeft);
    headerLeft -= headerPart.length;
    header.update(headerPart);
    payload.update(chunk.subarray(headerPart.length));
    onSignedRange?.(chunk);
  });
  if (header.digest('hex') !== createHash('sha256').update(layout.header.bytes).digest('hex')) {
    throw new FormatError('FORMAT_INVALID', 'paquet RPM : en-tête différent entre deux lectures');
  }
  payload.finish();
  return {
    format: 'rpm',
    ...metadata,
    size: source.size,
    digests,
    headerRange: { start: layout.headerStart, end: layout.headerEnd },
    index: readRpmIndex(layout, metadata.files, options.limits),
  };
}

/**
 * Sans PAYLOADCOMPRESSOR, rpm lit le payload en « gzip » (lib/rpmte.c) par zlib, qui laisse passer un
 * flux sans la magie gzip (gzread, mode transparent) : gzip si la magie est présente, sinon aucune.
 */
async function sniffGzip(source: ByteSource, offset: number, options: ParseOptions): Promise<Compression> {
  const magic = await source.read(offset, Math.min(2, source.size - offset), options.signal);
  return magic[0] === 0x1f && magic[1] === 0x8b ? 'gzip' : 'none';
}

export async function* rpmInnerStreams(source: ByteSource, options: ParseOptions): AsyncGenerator<InnerStream> {
  yield* rpmLayoutStreams(source, await readRpmLayout(source, options), options);
}

/** Flux internes d'un paquet dont l'en-tête est déjà lu. */
export async function* rpmLayoutStreams(
  source: ByteSource,
  layout: RpmLayout,
  options: ParseOptions,
): AsyncGenerator<InnerStream> {
  const { compression, files } = readRpmMetadata(layout.header, options.limits);
  const inventory = rpmInventory(layout.header, files);
  yield {
    name: 'header',
    data: source.stream(layout.headerStart, layout.header.byteLength, options.signal),
    inventory: () => inventory,
  };
  const size = source.size - layout.headerEnd;
  const digests = readPayloadDigests(layout.header);
  // Vérifiées aussi dans cette lecture : l'antivirus reçoit alors les octets que l'en-tête décrit.
  const stored = new PayloadDigestCheck(digests, 'stored');
  yield {
    name: 'payload.cpio',
    data: checkedPayload(
      decompress(
        observed(source.stream(layout.headerEnd, size, options.signal), stored),
        compression ?? (await sniffGzip(source, layout.headerEnd, options)),
        {
          maxOutputBytes: decompressionBudget(options.limits, size, Number.POSITIVE_INFINITY),
          limits: options.limits,
          inputBytes: size,
          signal: options.signal,
        },
      ),
      digests,
      stored,
    ),
  };
}

export const rpmFormat = {
  name: 'rpm',
  parse: parseRpm,
  innerStreams: rpmInnerStreams,
  compareVersions: compareRpmEvr,
} satisfies PackageFormat;
