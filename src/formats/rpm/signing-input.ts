// En-tête principal d'un RPM présenté au signataire (`rpm-header`, ADR-0009, docs/03 §3.4). La signature
// RSAHEADER couvre l'en-tête principal entier, magie de 8 octets comprise, comme SHA256HEADER (plage « H »
// de signatures_digests.md, documentation de rpm ; octets exacts vérifiés avec rpmsign et gpg dans
// test/e2e/publish/signer-rpm.test.ts). Elle ne couvre ni le lead, ni l'en-tête de signature, ni le payload.

import { FormatError, throwIfAborted } from '../common/errors.js';
import type { ParseOptions } from '../package-format.js';
import { parseRpmHeader, type RpmHeader } from './header.js';
import { readRpmMetadata } from './metadata.js';
import type { RpmHeaderClaims } from './signing-input.types.js';
import { PGP_HASH_SHA256, TAG } from './tags.js';

/** Bornes des champs journalisés avec la signature (le nom est borné par le signataire). */
const MAX_VERSION_LENGTH = 256;
const MAX_ARCH_LENGTH = 32;
const SHA256 = /^[0-9a-f]{64}$/;

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM à signer : ${reason}`);

/**
 * Le payload n'est lié à la signature que par l'empreinte inscrite dans l'en-tête : sans elle, le même
 * en-tête signé accepterait un autre payload. rpmbuild l'écrit depuis rpm 4.14, comme SHA256HEADER, déjà
 * exigé à l'upload.
 */
function requirePayloadDigest(header: RpmHeader): void {
  const digests = header.strings(TAG.PAYLOADDIGEST);
  const algorithms = header.uint32(TAG.PAYLOADDIGESTALGO);
  const isSha256 = algorithms.length === 1 && algorithms[0] === PGP_HASH_SHA256;
  if (!isSha256 || digests.length !== 1 || !SHA256.test(String(digests[0]))) {
    throw invalid('PAYLOADDIGEST SHA-256 absent');
  }
}

/**
 * Lit `bytes` comme exactement un en-tête principal de paquet binaire, avec les contrôles de la réception
 * des paquets, et rend ce que sa signature autoriserait, à comparer aux motifs liés à la clé.
 */
export function readRpmHeaderClaims(bytes: Uint8Array, options: ParseOptions): RpmHeaderClaims {
  throwIfAborted(options.signal);
  const header = parseRpmHeader(bytes, 'main', options.limits);
  if (header.byteLength !== bytes.length) throw invalid("octets après la fin de l'en-tête");
  // Un paquet source porte SOURCEPACKAGE et n'a pas de SOURCERPM (exigé par readRpmMetadata).
  if (header.has(TAG.SOURCEPACKAGE)) throw invalid('paquet source');
  requirePayloadDigest(header);
  const { name, version, arch, replaces } = readRpmMetadata(header, options.limits);
  if (version.length > MAX_VERSION_LENGTH || arch.length > MAX_ARCH_LENGTH) {
    throw invalid('version ou architecture trop longue');
  }
  return { name, version, arch, obsoletes: replaces.map((relation) => relation.name) };
}
