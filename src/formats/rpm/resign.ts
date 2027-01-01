// Mode `resign` (docs/03 §3.4) : la signature d'un RPM est remplacée, l'en-tête principal et le payload sont repris
// octet pour octet. Le payload peut faire 2 Gio : il n'est jamais chargé, l'appelant le copie depuis l'original.
// Ordre imposé : `inspectRpm`, signature de `header`, `replaceRpmSignature`, écriture, `verifyResignedRpm`.

import { createHash } from 'node:crypto';
import type { PackageDigests } from '#domain/package.js';
import { computeDigestsWithTail } from '../common/digests.js';
import { FormatError } from '../common/errors.js';
import type { ByteSource } from '../common/source.js';
import type { ParseOptions } from '../package-format.js';
import { parseRpmLayout, rpmLayoutStreams } from './format.js';
import { type RpmLayout, readRpmLayout } from './layout.js';
import { readPayloadDigests } from './payload-digests.js';
import type { InspectedRpm, ResignedRpm, ResignedRpmProof } from './resign.types.js';
import { writeLead, writeSignatureHeader } from './signature-header.js';
import type { SignatureHeaderFacts } from './signature-header.types.js';
import { TAG } from './tags.js';

interface InspectionFacts {
  readonly signature: SignatureHeaderFacts;
  readonly headerStart: number;
  readonly headerBytes: number;
  readonly nameVersionRelease: string;
  readonly sha256: string;
}

/** Faits de chaque paquet inspecté, hors de portée d'un objet fabriqué par un appelant. */
const inspections = new WeakMap<InspectedRpm, InspectionFacts>();

/**
 * Lit tout le paquet avec les contrôles de la réception : payload consommé jusqu'au bout, empreintes stockées et
 * décompressées comparées à l'en-tête. Un en-tête signé sans cela vaudrait pour un payload jamais vérifié.
 */
export async function inspectRpm(source: ByteSource, options: ParseOptions): Promise<InspectedRpm> {
  const layout = await readRpmLayout(source, options);
  const { header, headerStart } = layout;
  if (readPayloadDigests(header).sha256 === undefined) {
    throw new FormatError(
      'FORMAT_INVALID',
      'paquet RPM sans PAYLOADDIGEST : une signature ne couvrirait pas le payload',
    );
  }
  const md5 = createHash('md5');
  const parsed = await parseRpmLayout(source, layout, options, (chunk) => md5.update(chunk));
  const payloadSize = await decompressedPayloadSize(source, layout, options);
  // Copie (pas `slice`, qui rend une vue pour un Buffer) : l'appelant peut modifier ce qu'il reçoit.
  const inspected = { parsed, header: new Uint8Array(header.bytes) } as InspectedRpm;
  inspections.set(inspected, {
    signature: {
      headerSha1: createHash('sha1').update(header.bytes).digest('hex'),
      headerSha256: createHash('sha256').update(header.bytes).digest('hex'),
      md5: md5.digest('hex'),
      size: source.size - headerStart,
      payloadSize,
    },
    headerStart,
    headerBytes: header.byteLength,
    nameVersionRelease: [TAG.NAME, TAG.VERSION, TAG.RELEASE].map((tag) => header.string(tag)).join('-'),
    sha256: parsed.digests.sha256,
  });
  return inspected;
}

/** Lit chaque flux interne en entier, ce qui vérifie le payload ; rend la taille du payload décompressé. */
async function decompressedPayloadSize(source: ByteSource, layout: RpmLayout, options: ParseOptions): Promise<number> {
  let size = 0;
  for await (const stream of rpmLayoutStreams(source, layout, options)) {
    size = 0;
    for await (const chunk of stream.data) size += chunk.length;
  }
  return size;
}

function factsOf(inspected: InspectedRpm): InspectionFacts {
  const facts = inspections.get(inspected);
  if (facts === undefined) throw new FormatError('FORMAT_INVALID', 'paquet RPM non inspecté avant sa signature');
  return facts;
}

/** Début du paquet re-signé, et position d'où copier la suite ; `signature` : réponse à `rpm-header`. */
export function replaceRpmSignature(inspected: InspectedRpm, signature: Uint8Array): ResignedRpm {
  const facts = factsOf(inspected);
  const head = Buffer.concat([writeLead(facts.nameVersionRelease), writeSignatureHeader(facts.signature, signature)]);
  return { head, copyFrom: facts.headerStart, size: head.length + facts.signature.size };
}

/**
 * Prouve que `resigned` ne diffère de l'original inspecté que par sa signature (SEC-25) : le début est exactement
 * celui de `replaceRpmSignature`, l'en-tête principal et le payload sont ceux de l'original, et la signature est
 * celle du dépôt sur cet en-tête. Les deux fichiers sont relus en entier ; rend les empreintes du paquet re-signé.
 */
export async function verifyResignedRpm(
  files: { readonly original: ByteSource; readonly resigned: ByteSource },
  { inspected, signature, verifySignature }: ResignedRpmProof,
  options: ParseOptions,
): Promise<PackageDigests> {
  const { original, resigned } = files;
  const facts = factsOf(inspected);
  const expected = replaceRpmSignature(inspected, signature);
  if (resigned.size !== expected.size) throw altered('taille inattendue');
  const head = await resigned.read(0, expected.head.length, options.signal);
  if (!Buffer.from(head).equals(expected.head)) throw altered('en-tête de signature inattendu');
  const before = await computeDigestsWithTail(original, expected.copyFrom, options.signal);
  if (before.digests.sha256 !== facts.sha256) throw altered("original modifié depuis l'inspection");
  const after = await computeDigestsWithTail(resigned, expected.head.length, options.signal);
  if (after.tailSha256 !== before.tailSha256) throw altered('en-tête principal ou payload modifié');
  // rpm vérifiera la signature sur l'en-tête de ce fichier : c'est lui qui est présenté, pas celui de l'inspection.
  const header = await resigned.read(expected.head.length, facts.headerBytes, options.signal);
  const headerSha256 = createHash('sha256').update(header).digest('hex');
  if (headerSha256 !== facts.signature.headerSha256) throw altered('en-tête principal modifié');
  if ((await verifySignature(header, signature)) !== true) throw altered("signature d'en-tête invalide");
  return after.digests;
}

const altered = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `paquet RPM re-signé : ${reason}`);
