// Écriture du lead et de l'en-tête de signature d'un RPM re-signé (format_lead.md, format_header.md et
// format_v4.md de la documentation de rpm 6.0 ; tags et types comparés à des paquets de Rocky 9 et 10 et de
// rpmbuild dans test/e2e/publish/resign-rpm.test.ts). Rien ne vient de l'en-tête de signature d'origine : ses
// signatures, celles des fichiers (IMA, fs-verity) et sa réserve disparaissent avec lui.

import { at } from '../common/bytes.js';
import { FormatError } from '../common/errors.js';
import type { SignatureHeaderFacts } from './signature-header.types.js';
import { REGION, RPM_TYPE, SIG } from './tags.js';

interface SignatureTag {
  readonly tag: number;
  readonly type: number;
  readonly count: number;
  readonly data: Buffer;
}

const HEADER_MAGIC = Uint8Array.of(0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0);
const ENTRY_BYTES = 16;
const INTRO_BYTES = 16;
const LEAD_BYTES = 96;
const LEAD_NAME = { offset: 10, maxBytes: 65 };
const UINT32_MAX = 0xffffffff;

const binary = (tag: number, data: Buffer): SignatureTag => ({ tag, type: RPM_TYPE.BIN, count: data.length, data });
const text = (tag: number, value: string): SignatureTag => ({
  tag,
  type: RPM_TYPE.STRING,
  count: 1,
  data: Buffer.from(`${value}\0`, 'latin1'),
});

/** Tailles sur 32 bits, ou les deux sur 64 bits dès que l'une dépasse (constaté avec rpmbuild 4.19). */
function sizeTags({ size, payloadSize }: SignatureHeaderFacts): SignatureTag[] {
  const isLarge = size >= UINT32_MAX || payloadSize >= UINT32_MAX;
  const number = (tag: number, value: number): SignatureTag => {
    const data = Buffer.alloc(isLarge ? 8 : 4);
    if (isLarge) data.writeBigUInt64BE(BigInt(value));
    else data.writeUInt32BE(value);
    return { tag, type: isLarge ? RPM_TYPE.INT64 : RPM_TYPE.INT32, count: 1, data };
  };
  if (isLarge) return [number(SIG.LONGSIZE, size), number(SIG.LONGARCHIVESIZE, payloadSize)];
  return [number(SIG.SIZE, size), number(SIG.PAYLOADSIZE, payloadSize)];
}

function indexEntry(tag: number, type: number, offset: number, count: number): Buffer {
  const entry = Buffer.alloc(ENTRY_BYTES);
  entry.writeUInt32BE(tag, 0);
  entry.writeUInt32BE(type, 4);
  entry.writeInt32BE(offset, 8);
  entry.writeUInt32BE(count, 12);
  return entry;
}

/** En-tête dont la région couvre tout, entrées triées par tag, complété à un multiple de 8 octets. */
function writeHeader(tags: readonly SignatureTag[]): Buffer {
  const index: Buffer[] = [];
  const store: Buffer[] = [];
  let length = 0;
  for (const { tag, type, count, data } of [...tags].sort((a, b) => a.tag - b.tag)) {
    const isNumber = type === RPM_TYPE.INT32 || type === RPM_TYPE.INT64;
    const padding = isNumber ? paddingTo(data.length, length) : 0;
    index.push(indexEntry(tag, type, length + padding, count));
    store.push(Buffer.alloc(padding), data);
    length += padding + data.length;
  }
  const entries = tags.length + 1;
  const region = indexEntry(REGION.SIGNATURES, RPM_TYPE.BIN, length, ENTRY_BYTES);
  const trailer = indexEntry(REGION.SIGNATURES, RPM_TYPE.BIN, -entries * ENTRY_BYTES, ENTRY_BYTES);
  const intro = Buffer.alloc(INTRO_BYTES);
  intro.set(HEADER_MAGIC);
  intro.writeUInt32BE(entries, 8);
  intro.writeUInt32BE(length + ENTRY_BYTES, 12);
  const header = Buffer.concat([intro, region, ...index, ...store, trailer]);
  return Buffer.concat([header, Buffer.alloc(paddingTo(8, header.length))]);
}

/** Octets à ajouter à `length` pour atteindre un multiple de `alignment`. */
function paddingTo(alignment: number, length: number): number {
  return (alignment - (length % alignment)) % alignment;
}

/** En-tête de signature : tags d'un paquet v4, sans RESERVEDSPACE, simple réserve pour signer sur place. */
export function writeSignatureHeader(facts: SignatureHeaderFacts, signature: Uint8Array): Buffer {
  requireRsaSignature(signature);
  return writeHeader([
    binary(SIG.RSA, Buffer.from(signature)),
    text(SIG.SHA1, facts.headerSha1),
    text(SIG.SHA256, facts.headerSha256),
    binary(SIG.MD5, Buffer.from(facts.md5, 'hex')),
    ...sizeTags(facts),
  ]);
}

/**
 * Lead d'un paquet binaire. Seuls la magie, la version, le type et le type de signature comptent, le reste est
 * historique (format_lead.md) : réécrit ici, car aucune signature ne le couvre. Architecture à zéro, comme dans un
 * paquet v6 (format_v6.md).
 */
export function writeLead(nameVersionRelease: string): Buffer {
  const lead = Buffer.alloc(LEAD_BYTES);
  lead.set([0xed, 0xab, 0xee, 0xdb, 3, 0]);
  lead.write(nameVersionRelease, LEAD_NAME.offset, LEAD_NAME.maxBytes, 'latin1');
  lead.writeUInt16BE(1, 76);
  lead.writeUInt16BE(5, 78);
  return lead;
}

const PACKET_SIGNATURE = 2;
const ALGORITHM_RSA = 1;
/** SHA-256, SHA-384 et SHA-512 (RFC 4880 §9.4). */
const STRONG_HASHES: ReadonlySet<number> = new Set([8, 9, 10]);

/**
 * Exactement un paquet de signature OpenPGP v4 binaire, RSA (RFC 4880 §5.2.3) : RSAHEADER n'admet que RSA
 * (format_v4.md), et des octets en plus seraient publiés sans être compris. La validité n'est pas vérifiée ici.
 */
function requireRsaSignature(signature: Uint8Array): void {
  const start = packetBodyStart(signature);
  const [version, type, algorithm, hash] = signature.subarray(start);
  const isBinaryV4 = version === 4 && type === 0;
  if (!isBinaryV4 || algorithm !== ALGORITHM_RSA || hash === undefined || !STRONG_HASHES.has(hash)) {
    throw invalidSignature();
  }
}

/** Début du corps d'un paquet de signature qui occupe tous les octets (RFC 4880 §4.2), sinon erreur. */
function packetBodyStart(bytes: Uint8Array): number {
  if (bytes.length < 6) throw invalidSignature();
  const first = at(bytes, 0);
  const second = at(bytes, 1);
  const isNewFormat = first === (0xc0 | PACKET_SIGNATURE);
  const oldLengthType = first - (0x80 | (PACKET_SIGNATURE << 2));
  let start: number;
  let length: number;
  if (isNewFormat && second < 192) [start, length] = [2, second];
  else if (isNewFormat && second < 224) [start, length] = [3, ((second - 192) << 8) + at(bytes, 2) + 192];
  else if (oldLengthType === 0) [start, length] = [2, second];
  else if (oldLengthType === 1) [start, length] = [3, (second << 8) + at(bytes, 2)];
  else throw invalidSignature();
  if (start + length !== bytes.length) throw invalidSignature();
  return start;
}

function invalidSignature(): FormatError {
  return new FormatError('FORMAT_INVALID', "signature d'en-tête RPM autre qu'un paquet OpenPGP v4 RSA");
}
