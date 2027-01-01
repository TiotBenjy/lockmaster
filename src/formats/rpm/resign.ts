// Mode `resign` (docs/03 §3.4) : la signature d'un RPM est remplacée, l'en-tête principal et le payload sont repris
// octet pour octet. Le payload peut faire 2 Gio : il n'est jamais chargé, l'appelant le copie depuis l'original.
//
// Ordre imposé à l'appelant, dont aucune étape n'est facultative :
// 1. `inspectRpm` dans un worker d'analyse, puis `inspectedRpmFromAnalysisWorker` à la frontière du pool ;
// 2. comparer `parsed` au paquet approuvé : sha256 du blob, nom, version, architecture. Rien ici ne sait quel paquet
//    l'a été ;
// 3. faire signer `header` par le signataire (`rpm-header`) ;
// 4. `replaceRpmSignature`, puis écrire `head` et la suite de l'original ;
// 5. `verifyResignedRpm` sur le fichier écrit, avec la clé publique du dépôt ;
// 6. analyser ce fichier par ClamAV (SEC-25) ;
// 7. le stocker sous le sha256 rendu par l'étape 5.
// Un échec ou un dépassement de délai, à toute étape, laisse le paquet non publié.

import { createHash } from 'node:crypto';
import type { PackageDigests } from '#domain/package.js';
import { computeDigests, computeDigestsWithTail } from '../common/digests.js';
import { FormatError } from '../common/errors.js';
import type { ByteSource } from '../common/source.js';
import type { ParseOptions } from '../package-format.js';
import { parseRpmLayout, rpmLayoutStreams } from './format.js';
import { inspectionOf, registerInspectedRpm, sha256Hex } from './inspected-rpm.js';
import { type RpmLayout, readRpmLayout } from './layout.js';
import { readPayloadDigests } from './payload-digests.js';
import type { InspectedRpm, ResignedRpm, ResignedRpmProof, RpmInspectionReport } from './resign.types.js';
import { writeLead, writeSignatureHeader } from './signature-header.js';
import type { SignatureHeaderFacts } from './signature-header.types.js';

/** `epoch:` en tête d'une version : le lead porte « nom-version-release », sans elle. */
const EPOCH_PREFIX = /^\d+:/;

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
  return registerInspectedRpm({
    parsed,
    header: header.bytes,
    headerSha256: sha256Hex(header.bytes),
    headerStart,
    md5: md5.digest('hex'),
    payloadSize,
  });
}

/** Données à rendre par un worker d'analyse ; le fil principal en refait une inspection à la frontière du pool. */
export function rpmInspectionReport(inspected: InspectedRpm): RpmInspectionReport {
  return structuredClone(inspectionOf(inspected));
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

function signatureFacts(report: RpmInspectionReport): SignatureHeaderFacts {
  return {
    headerSha1: createHash('sha1').update(report.header).digest('hex'),
    headerSha256: report.headerSha256,
    md5: report.md5,
    size: report.parsed.size - report.headerStart,
    payloadSize: report.payloadSize,
  };
}

/** Début du paquet re-signé, et position d'où copier la suite ; `signature` : réponse à `rpm-header`. */
export function replaceRpmSignature(inspected: InspectedRpm, signature: Uint8Array): ResignedRpm {
  const report = inspectionOf(inspected);
  const { name, version } = report.parsed;
  const lead = writeLead(`${name}-${version.replace(EPOCH_PREFIX, '')}`);
  const facts = signatureFacts(report);
  const head = Buffer.concat([lead, writeSignatureHeader(facts, signature)]);
  return { head, copyFrom: report.headerStart, size: head.length + facts.size };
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
  const report = inspectionOf(inspected);
  const expected = replaceRpmSignature(inspected, signature);
  if (resigned.size !== expected.size) throw altered('taille inattendue');
  const head = await resigned.read(0, expected.head.length, options.signal);
  if (!Buffer.from(head).equals(expected.head)) throw altered('en-tête de signature inattendu');
  // Empreinte que doit avoir l'artefact entier : comparée à celle qui est rendue, elle porte sur la même lecture.
  const expectedSha256 = createHash('sha256').update(expected.head);
  const before = await computeDigestsWithTail(original, expected.copyFrom, options.signal, (chunk) =>
    expectedSha256.update(chunk),
  );
  if (before.digests.sha256 !== report.parsed.digests.sha256) throw altered("original modifié depuis l'inspection");
  const digests = await computeDigests(resigned, options.signal);
  if (digests.sha256 !== expectedSha256.digest('hex')) throw altered('contenu différent de celui attendu');
  // rpm vérifiera la signature sur l'en-tête de ce fichier : c'est lui qui est présenté, pas celui de l'inspection.
  const header = await resigned.read(expected.head.length, report.header.length, options.signal);
  if (sha256Hex(header) !== report.headerSha256) throw altered('en-tête principal modifié');
  if ((await verifySignature(header, signature)) !== true) throw altered("signature d'en-tête invalide");
  return digests;
}

const altered = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `paquet RPM re-signé : ${reason}`);
