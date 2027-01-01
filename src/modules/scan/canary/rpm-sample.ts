import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { eicarBytes } from '../clamd-probe-streams.js';
import { cpioArchive } from './archives.js';
import { CANARY_FILE, CANARY_NAME, CANARY_RELEASE, CANARY_VERSION } from './identity.js';
import type { CanarySample } from './types.js';

// Échantillon .rpm v4 du canari (lib/rpmlead.c, lib/header.c de rpm 4.19) : lead de 96 octets, en-tête de
// signature (région 62, SHA256HEADER et SIZE), en-tête principal (région 63, identité et payload), payload
// cpio gzip qui contient le fichier de test. clamd n'ouvre pas le conteneur RPM : seul payload.cpio
// décompressé par le lecteur RPM le montre. L'en-tête ne déclare aucun fichier : rien n'est installé.

const TRAPPED_STREAM = 'payload.cpio';
const LEAD_BYTES = 96;
const SIGNATURE_REGION = 62;
const IMMUTABLE_REGION = 63;
const TYPE_INT32 = 4;
const TYPE_STRING = 6;
const TYPE_BIN = 7;
const ENTRY_BYTES = 16;
const HEADER_MAGIC = [0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0];
const TAG = {
  name: 1000,
  version: 1001,
  release: 1002,
  arch: 1022,
  sourceRpm: 1044,
  payloadFormat: 1124,
  payloadCompressor: 1125,
  signatureSize: 1000,
  signatureSha256: 273,
} as const;

interface HeaderEntry {
  readonly tag: number;
  readonly type: typeof TYPE_INT32 | typeof TYPE_STRING;
  readonly data: Buffer;
}

function stringEntry(tag: number, value: string): HeaderEntry {
  return { tag, type: TYPE_STRING, data: Buffer.from(`${value}\0`, 'utf8') };
}

function int32Entry(tag: number, value: number): HeaderEntry {
  const data = Buffer.alloc(4);
  data.writeUInt32BE(value);
  return { tag, type: TYPE_INT32, data };
}

/** Entrée d'index : tag, type, décalage dans les données, nombre d'éléments (un par entrée ici). */
function indexEntry(tag: number, type: number, offset: number, count: number): Buffer {
  const entry = Buffer.alloc(ENTRY_BYTES);
  entry.writeUInt32BE(tag, 0);
  entry.writeUInt32BE(type, 4);
  entry.writeInt32BE(offset, 8);
  entry.writeUInt32BE(count, 12);
  return entry;
}

/**
 * En-tête : magie, nombre d'entrées, taille des données, index (région en tête), données triées par tag
 * (entiers alignés sur 4 octets), puis le trailer de région qui désigne tout l'index.
 */
function buildHeader(entries: readonly HeaderEntry[], region: number): Buffer {
  const sorted = [...entries].sort((left, right) => left.tag - right.tag);
  const index: Buffer[] = [];
  const data: Buffer[] = [];
  let size = 0;
  for (const entry of sorted) {
    const padding = entry.type === TYPE_INT32 ? (4 - (size % 4)) % 4 : 0;
    data.push(Buffer.alloc(padding));
    size += padding;
    index.push(indexEntry(entry.tag, entry.type, size, 1));
    data.push(entry.data);
    size += entry.data.length;
  }
  const entryCount = sorted.length + 1;
  const trailer = indexEntry(region, TYPE_BIN, -(ENTRY_BYTES * entryCount), ENTRY_BYTES);
  const counts = Buffer.alloc(8);
  counts.writeUInt32BE(entryCount, 0);
  counts.writeUInt32BE(size + ENTRY_BYTES, 4);
  const regionEntry = indexEntry(region, TYPE_BIN, size, ENTRY_BYTES);
  return Buffer.concat([Buffer.from(HEADER_MAGIC), counts, regionEntry, ...index, ...data, trailer]);
}

/** Lead : magie, version 3.0, paquet binaire, nom, système 1, signature de type en-tête (5). */
function buildLead(): Buffer {
  const lead = Buffer.alloc(LEAD_BYTES);
  Buffer.from([0xed, 0xab, 0xee, 0xdb]).copy(lead, 0);
  lead[4] = 3;
  lead.writeUInt16BE(1, 8);
  lead.write(`${CANARY_NAME}-${CANARY_VERSION}-${CANARY_RELEASE}`, 10, 65, 'latin1');
  lead.writeUInt16BE(1, 76);
  lead.writeUInt16BE(5, 78);
  return lead;
}

export function rpmSample(): CanarySample {
  const payload = gzipSync(cpioArchive([{ name: `./${CANARY_FILE}`, data: eicarBytes() }]));
  const header = buildHeader(
    [
      stringEntry(TAG.name, CANARY_NAME),
      stringEntry(TAG.version, CANARY_VERSION),
      stringEntry(TAG.release, CANARY_RELEASE),
      stringEntry(TAG.arch, 'noarch'),
      stringEntry(TAG.sourceRpm, `${CANARY_NAME}-${CANARY_VERSION}-${CANARY_RELEASE}.src.rpm`),
      stringEntry(TAG.payloadFormat, 'cpio'),
      stringEntry(TAG.payloadCompressor, 'gzip'),
    ],
    IMMUTABLE_REGION,
  );
  const signature = buildHeader(
    [
      stringEntry(TAG.signatureSha256, createHash('sha256').update(header).digest('hex')),
      int32Entry(TAG.signatureSize, header.length + payload.length),
    ],
    SIGNATURE_REGION,
  );
  // L'en-tête de signature est complété à un multiple de 8 octets (lib/signature.c).
  const padding = Buffer.alloc((8 - (signature.length % 8)) % 8);
  return { bytes: Buffer.concat([buildLead(), signature, padding, header, payload]), trappedStream: TRAPPED_STREAM };
}
