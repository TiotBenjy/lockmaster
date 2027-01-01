// Format .apk v2 : lecture complète (membres, signatures, contrôle, .PKGINFO, datahash vérifié,
// identifiant C:) et flux internes pour l'antivirus (SEC-01) : contrôle puis données décompressés.

import { createHash } from 'node:crypto';
import type { ParsedPackage } from '#domain/package.js';
import { decompress } from '../common/decompress.js';
import { computeDigestsWithTail } from '../common/digests.js';
import { FormatError } from '../common/errors.js';
import { installedTar } from '../common/installed-tar.js';
import { decompressionBudget } from '../common/limits.js';
import type { ByteSource } from '../common/source.js';
import type { InnerStream, PackageFormat, ParseOptions } from '../package-format.js';
import { requireBoundedDirectoryPath } from './directory-path.js';
import { DirectorylessReplacesCheck } from './directoryless-replaces.js';
import { buildApkIndexBlock } from './index-builder.js';
import { APK_SCRIPTS, readApkLayout } from './layout.js';
import { readApkMetadata } from './metadata.js';
import { parsePkgInfo } from './pkginfo.js';
import { compareApkVersion } from './version.js';

export async function parseApk(source: ByteSource, options: ParseOptions): Promise<ParsedPackage> {
  const layout = await readApkLayout(source, options);
  const info = parsePkgInfo(layout.pkginfo, options.limits);
  const { datahash, ...metadata } = readApkMetadata(info);
  const controlBytes = await source.read(layout.control.offset, layout.control.length, options.signal);
  const { digests, tailSha256 } = await computeDigestsWithTail(source, layout.dataStart, options.signal);
  if (tailSha256 !== datahash) throw new FormatError('FORMAT_INVALID', 'paquet APK : datahash faux');
  const indexChecksum = `Q1${createHash('sha1').update(controlBytes).digest('base64')}`;
  // Un paquet qu'aucun index signé ne peut décrire (relation démesurée, par exemple) est refusé ici :
  // approuvé, il ferait échouer la publication de tout le canal.
  buildApkIndexBlock({ ...metadata, size: source.size, indexChecksum });
  return {
    format: 'apk',
    ...metadata,
    size: source.size,
    digests,
    maintainerScripts: APK_SCRIPTS.filter((script) => layout.controlFiles.has(script)),
    indexChecksum,
    signatures: layout.signatures,
  };
}

async function* once(bytes: Uint8Array): AsyncGenerator<Uint8Array> {
  yield bytes;
}

export async function* apkInnerStreams(source: ByteSource, options: ParseOptions): AsyncGenerator<InnerStream> {
  const layout = await readApkLayout(source, options);
  yield { name: 'control.tar', data: once(layout.control.data) };
  const size = source.size - layout.dataStart;
  const data = decompress(source.stream(layout.dataStart, size, options.signal), 'gzip', {
    maxOutputBytes: decompressionBudget(options.limits, size, Number.POSITIVE_INFINITY),
    limits: options.limits,
    inputBytes: size,
    signal: options.signal,
  });
  const check = new DirectorylessReplacesCheck(parsePkgInfo(layout.pkginfo, options.limits).all('replaces'));
  // Fin d'archive facultative, comme pour le membre contrôle : le membre gzip borne déjà le flux.
  const installed = installedTar(data, options.limits, false, (entry) => {
    requireBoundedDirectoryPath(entry);
    check.add(entry);
  });
  yield {
    name: 'data.tar',
    data: checkedAtEnd(installed.data, check),
    inventory: () => ({ ...installed.inventory(), writesDirectoryLine: check.hasDirectoryLine }),
  };
}

/** L'erreur sort du flux lui-même, comme une erreur de structure : l'inspection ne peut pas l'ignorer. */
async function* checkedAtEnd(
  data: AsyncIterable<Uint8Array>,
  check: DirectorylessReplacesCheck,
): AsyncGenerator<Uint8Array> {
  yield* data;
  check.finish();
}

export const apkFormat = {
  name: 'apk',
  parse: parseApk,
  innerStreams: apkInnerStreams,
  compareVersions: compareApkVersion,
} satisfies PackageFormat;
