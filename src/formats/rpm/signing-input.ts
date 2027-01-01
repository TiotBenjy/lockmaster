// En-tête principal d'un RPM présenté au signataire (`rpm-header`, ADR-0009, docs/03 §3.4). La signature
// RSAHEADER couvre l'en-tête principal entier, magie de 8 octets comprise, comme SHA256HEADER (plage « H »
// de signatures_digests.md, documentation de rpm ; octets exacts vérifiés avec rpmsign et gpg dans
// test/e2e/publish/signer-rpm.test.ts). Elle ne couvre ni le lead, ni l'en-tête de signature, ni le payload.

import { FormatError, throwIfAborted } from '../common/errors.js';
import type { ParseOptions } from '../package-format.js';
import { parseRpmHeader, type RpmHeader } from './header.js';
import { RPM_NAME, readRpmMetadata } from './metadata.js';
import { readPayloadDigests } from './payload-digests.js';
import type { PayloadDigests } from './payload-digests.types.js';
import type { RpmHeaderClaims } from './signing-input.types.js';
import { TAG } from './tags.js';

/** Bornes des champs journalisés avec la signature (le nom est borné par le signataire). */
const MAX_VERSION_LENGTH = 256;
const MAX_ARCH_LENGTH = 32;
/** Au plus 68 constatés dans les dépôts de Rocky 9 et 10 (`default-fonts-core-sans`). */
const MAX_OBSOLETES = 1000;

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM à signer : ${reason}`);

/**
 * Empreintes qui lient le payload à la signature ; PAYLOADDIGEST est obligatoire (écrit par rpmbuild depuis rpm
 * 4.14, comme SHA256HEADER, déjà exigé à l'upload). Il ne suffit pas : rpm admet aussi un payload dont
 * l'empreinte est dans PAYLOADDIGESTALT (payload-digests.ts). Le signataire ne voit pas le payload : la réception
 * compare ces valeurs, ici elles sont seulement rendues pour le journal.
 */
function requiredPayloadDigests(header: RpmHeader): PayloadDigests {
  const digests = readPayloadDigests(header);
  if (digests.sha256 === undefined) throw invalid('PAYLOADDIGEST SHA-256 absent');
  return digests;
}

/**
 * Bornes des champs que la signature engage ; les noms visés par Obsoletes ont la forme d'un nom de paquet (ni
 * dépendance riche, ni chemin). Le pipeline appelle la même fonction avant d'approuver un paquet à re-signer.
 */
export function assertSignableRpmClaims({
  version,
  arch,
  obsoletes,
}: Omit<RpmHeaderClaims, 'name' | 'payloadDigests'>) {
  if (version.length > MAX_VERSION_LENGTH || arch.length > MAX_ARCH_LENGTH) {
    throw invalid('version ou architecture trop longue');
  }
  if (obsoletes.length > MAX_OBSOLETES) {
    throw new FormatError('FORMAT_LIMIT_EXCEEDED', "en-tête RPM : trop d'Obsoletes");
  }
  if (!obsoletes.every((name) => RPM_NAME.test(name))) {
    throw invalid("nom visé par Obsoletes autre qu'un nom de paquet");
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
  const payloadDigests = requiredPayloadDigests(header);
  const { name, version, arch, replaces } = readRpmMetadata(header, options.limits);
  const obsoletes = replaces.map((relation) => relation.name);
  assertSignableRpmClaims({ version, arch, obsoletes });
  return { name, version, arch, obsoletes, payloadDigests };
}
