// Frontière du pool d'analyse (mode `resign`). L'inspection décompresse du contenu non fiable, donc tourne dans un
// worker ; `InspectedRpm` ne traverse pas `postMessage`. Seul le module du pool, une fois le message validé, refait
// ici l'objet dans le fil principal (règle `rpm-worker-inspection-only-pool` de .dependency-cruiser.cjs) : ailleurs,
// cette fonction permettrait de signer un paquet qui n'a pas été inspecté.

import { FormatError } from '../common/errors.js';
import { registerInspectedRpm, sha256Hex } from './inspected-rpm.js';
import type { InspectedRpm, RpmInspectionReport } from './resign.types.js';

const LEAD_BYTES = 96;
const HEADER_ALIGNMENT = 8;
/** Magie d'un en-tête RPM et de sa version (format_header.md, documentation de rpm). */
const HEADER_MAGIC = Buffer.from([0x8e, 0xad, 0xe8, 0x01]);
const SHA256 = /^[0-9a-f]{64}$/;
const MD5 = /^[0-9a-f]{32}$/;

/** L'en-tête est à la place annoncée, entre le lead et un payload non vide. */
function isPlacedInFile({ parsed, header, headerStart }: RpmInspectionReport): boolean {
  const headerEnd = headerStart + header.length;
  const isAligned = Number.isSafeInteger(headerStart) && headerStart % HEADER_ALIGNMENT === 0;
  const isInFile = Number.isSafeInteger(parsed.size) && headerStart > LEAD_BYTES && headerEnd < parsed.size;
  const range = parsed.headerRange;
  return isAligned && isInFile && range?.start === headerStart && range.end === headerEnd;
}

/**
 * Refait l'inspection reçue d'un worker d'analyse. Ces contrôles arrêtent un message altéré ou incohérent ; que le
 * payload ait été lu et vérifié n'est garanti que par l'origine du message, d'où l'appelant unique.
 */
export function inspectedRpmFromAnalysisWorker(report: RpmInspectionReport): InspectedRpm {
  const { parsed, header, headerSha256, md5, payloadSize } = report;
  const hasHeader = HEADER_MAGIC.equals(header.subarray(0, HEADER_MAGIC.length)) && sha256Hex(header) === headerSha256;
  const hasDigests = SHA256.test(parsed.digests.sha256) && MD5.test(md5);
  const hasPayloadSize = Number.isSafeInteger(payloadSize) && payloadSize >= 0;
  if (parsed.format !== 'rpm' || !hasHeader || !hasDigests || !hasPayloadSize || !isPlacedInFile(report)) {
    throw new FormatError('FORMAT_INVALID', "inspection RPM incohérente reçue d'un worker d'analyse");
  }
  return registerInspectedRpm(report);
}
