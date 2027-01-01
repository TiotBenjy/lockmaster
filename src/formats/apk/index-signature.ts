// APKINDEX.tar.gz publié (docs/03 §4.3) : flux gzip n°1, un tar SANS bloc de fin contenant
// `.SIGN.RSA256.<clé>.rsa.pub`, puis flux n°2 signé. apk lit les deux comme un seul tar et cherche la clé du
// même nom dans /etc/apk/keys (constaté sur Alpine 3.20 et 3.22, test/e2e/publish/apk-client.test.ts).

import { gzipSync } from 'node:zlib';
import { FormatError } from '../common/errors.js';
import { readGzipMember } from '../common/gzip-member.js';
import { BufferSource } from '../common/source.js';
import { parseTar } from '../common/tar.js';
import { writeCanonicalTar } from '../common/tar-canonical.js';
import type { ParseOptions } from '../package-format.js';
import type { SignedApkIndex } from './index-builder.types.js';

const ENTRY_PREFIX = '.SIGN.RSA256.';
const KEY_FILE = /^[A-Za-z0-9][A-Za-z0-9._@+-]*\.rsa\.pub$/;
/** En-tête, signature RSA 4096 (512 octets), et marge. */
const MAX_SIGNATURE_TAR_BYTES = 16 * 1024;

const invalid = (reason: string) => new FormatError('FORMAT_INVALID', `APKINDEX.tar.gz : ${reason}`);

/**
 * Flux n°1. Niveau 0 (stocké) : une signature ne se compresse pas, et les octets ne dépendent pas de la
 * version de zlib, ce qui permet à la lecture de comparer le flux entier.
 */
function signatureMember(keyFile: string, signature: Uint8Array): Uint8Array {
  if (!KEY_FILE.test(keyFile)) throw invalid('nom de clé invalide');
  const entry = { path: `${ENTRY_PREFIX}${keyFile}`, mode: 0o644, data: signature };
  return gzipSync(writeCanonicalTar([entry], { endMarker: false }), { level: 0 });
}

export function signedApkIndex({ keyFile, signature, index }: SignedApkIndex): Uint8Array {
  return Buffer.concat([signatureMember(keyFile, signature), index]);
}

/**
 * Sépare les deux flux. Le premier n'est pas signé : il doit être exactement, octet pour octet, celui que
 * `signedApkIndex` écrit, sans rien d'autre qu'apk pourrait lire. Tout le reste du fichier est rendu dans
 * `index`, à vérifier avec la signature.
 */
export async function readSignedApkIndex(bytes: Uint8Array, options: ParseOptions): Promise<SignedApkIndex> {
  const member = await readGzipMember(new BufferSource(bytes), 0, {
    maxOutputBytes: MAX_SIGNATURE_TAR_BYTES,
    signal: options.signal,
  });
  const [entry, ...others] = parseTar(member.data, {
    maxEntries: 1,
    maxEntryBytes: MAX_SIGNATURE_TAR_BYTES,
    maxExtendedHeaderBytes: 0,
    requireEndMarker: false,
    signal: options.signal,
  });
  if (entry === undefined || others.length > 0 || !entry.path.startsWith(ENTRY_PREFIX)) {
    throw invalid('signature RSA256 attendue en premier');
  }
  const keyFile = entry.path.slice(ENTRY_PREFIX.length);
  const signature = entry.data;
  const actual = Buffer.from(bytes.buffer, bytes.byteOffset, member.length);
  if (!actual.equals(signatureMember(keyFile, signature))) throw invalid('flux de signature non conforme');
  const index = bytes.subarray(member.length);
  if (index.length === 0) throw invalid('flux signé absent');
  return { keyFile, signature, index };
}
