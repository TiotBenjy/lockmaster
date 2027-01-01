// Frontière du pool d'analyse (mode `resign`). L'inspection décompresse du contenu non fiable, donc tourne dans un
// worker ; `InspectedRpm` ne traverse pas `postMessage`. Seul le module du pool, une fois le message validé, refait
// ici l'objet dans le fil principal (règle `rpm-worker-inspection-only-pool` de .dependency-cruiser.cjs) : ailleurs,
// cette fonction permettrait de signer un paquet qui n'a pas été inspecté.

import { FormatError } from '../common/errors.js';
import type { ByteSource } from '../common/source.js';
import type { ParseOptions } from '../package-format.js';
import { registerInspectedRpm, sha256Hex } from './inspected-rpm.js';
import { locateMainHeader } from './layout.js';
import type { InspectedRpm, RpmInspectionReport } from './resign.types.js';

/** Magie d'un en-tête RPM et de sa version (format_header.md, documentation de rpm). */
const HEADER_MAGIC = Buffer.from([0x8e, 0xad, 0xe8, 0x01]);
const SHA256 = /^[0-9a-f]{64}$/;
const MD5 = /^[0-9a-f]{32}$/;

/** La plage publiée est celle de l'en-tête, suivie d'un payload non vide ; `isHeaderOfSource` contrôle la position. */
function hasConsistentRange({ parsed, header, headerStart }: RpmInspectionReport): boolean {
  const headerEnd = headerStart + header.length;
  const range = parsed.headerRange;
  return range?.start === headerStart && range.end === headerEnd && headerEnd < parsed.size;
}

/**
 * L'en-tête annoncé est celui que rpm lira dans l'original. Sans cette relecture, un worker compromis ferait signer
 * un en-tête inventé, ou celui d'un RPM caché dans le payload d'un autre.
 */
async function isHeaderOfSource(source: ByteSource, report: RpmInspectionReport, options: ParseOptions) {
  if (source.size !== report.parsed.size) return false;
  const { headerStart, length } = await locateMainHeader(source, options);
  if (headerStart !== report.headerStart || length !== report.header.length) return false;
  const header = await source.read(headerStart, length, options.signal);
  return Buffer.from(header).equals(report.header);
}

/**
 * Refait l'inspection reçue d'un worker d'analyse, `source` étant l'original. L'en-tête est relu ici ; que le payload
 * ait été lu et vérifié n'est garanti que par l'origine du message, d'où l'appelant unique.
 */
export async function inspectedRpmFromAnalysisWorker(
  source: ByteSource,
  message: RpmInspectionReport,
  options: ParseOptions,
): Promise<InspectedRpm> {
  // Copie : le message ne doit pas pouvoir changer entre les contrôles et l'enregistrement.
  const report = structuredClone(message);
  checkReport(report);
  if (!(await isHeaderOfSource(source, report, options))) {
    throw new FormatError('FORMAT_INVALID', "en-tête RPM reçu d'un worker d'analyse différent de celui du fichier");
  }
  return registerInspectedRpm(report);
}

function checkReport(report: RpmInspectionReport): void {
  const { parsed, header, headerSha256, md5, payloadSize } = report;
  const hasHeader = HEADER_MAGIC.equals(header.subarray(0, HEADER_MAGIC.length)) && sha256Hex(header) === headerSha256;
  const hasDigests = SHA256.test(parsed.digests.sha256) && MD5.test(md5);
  const hasPayloadSize = Number.isSafeInteger(payloadSize) && payloadSize >= 0;
  if (parsed.format !== 'rpm' || !hasHeader || !hasDigests || !hasPayloadSize || !hasConsistentRange(report)) {
    throw new FormatError('FORMAT_INVALID', "inspection RPM incohérente reçue d'un worker d'analyse");
  }
}
