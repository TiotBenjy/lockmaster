// Format .rpm : lecture complète (lead, signature, en-tête principal, métadonnées, empreintes dont
// celles du payload stocké) et flux internes pour l'antivirus (SEC-01) : l'en-tête, qui contient les
// scriptlets, puis le payload cpio décompressé, dont les empreintes sont vérifiées à la fin du flux. Le
// payload n'est jamais extrait.

import type { ParsedPackage } from '#domain/package.js';
import { type Compression, decompress } from '../common/decompress.js';
import { computeDigestsWithTail } from '../common/digests.js';
import { decompressionBudget } from '../common/limits.js';
import type { ByteSource } from '../common/source.js';
import type { InnerStream, PackageFormat, ParseOptions } from '../package-format.js';
import { readRpmIndex } from './index-data.js';
import { rpmInventory } from './inventory.js';
import { readRpmLayout } from './layout.js';
import { readRpmMetadata } from './metadata.js';
import { checkedPayload, PayloadDigestCheck, readPayloadDigests } from './payload-digests.js';
import { compareRpmEvr } from './version.js';

export async function parseRpm(source: ByteSource, options: ParseOptions): Promise<ParsedPackage> {
  const layout = await readRpmLayout(source, options);
  const { compression: _compression, ...metadata } = readRpmMetadata(layout.header, options.limits);
  const payload = new PayloadDigestCheck(readPayloadDigests(layout.header), 'stored');
  const { digests } = await computeDigestsWithTail(source, layout.headerEnd, options.signal, (chunk) =>
    payload.update(chunk),
  );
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
  const layout = await readRpmLayout(source, options);
  const { compression, files } = readRpmMetadata(layout.header, options.limits);
  const inventory = rpmInventory(layout.header, files);
  yield {
    name: 'header',
    data: source.stream(layout.headerStart, layout.header.byteLength, options.signal),
    inventory: () => inventory,
  };
  const size = source.size - layout.headerEnd;
  yield {
    name: 'payload.cpio',
    data: checkedPayload(
      decompress(
        source.stream(layout.headerEnd, size, options.signal),
        compression ?? (await sniffGzip(source, layout.headerEnd, options)),
        {
          maxOutputBytes: decompressionBudget(options.limits, size, Number.POSITIVE_INFINITY),
          limits: options.limits,
          signal: options.signal,
        },
      ),
      readPayloadDigests(layout.header),
    ),
  };
}

export const rpmFormat = {
  name: 'rpm',
  parse: parseRpm,
  innerStreams: rpmInnerStreams,
  compareVersions: compareRpmEvr,
} satisfies PackageFormat;
