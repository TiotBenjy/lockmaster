// Registre des paquets inspectés (mode `resign`). Le créer est réservé à `inspectRpm` et à la frontière du pool
// d'analyse : la règle `rpm-inspection-registry-private` de .dependency-cruiser.cjs interdit tout autre import.

import { createHash } from 'node:crypto';
import { FormatError } from '../common/errors.js';
import type { InspectedRpm, RpmInspectionReport } from './resign.types.js';

/** Rapport de chaque paquet inspecté, hors de portée d'un objet fabriqué ou modifié par un appelant. */
const inspections = new WeakMap<InspectedRpm, RpmInspectionReport>();

export function registerInspectedRpm(report: RpmInspectionReport): InspectedRpm {
  // Copies (pas `slice`, qui rend une vue pour un Buffer) : l'appelant peut modifier ce qu'il reçoit.
  const inspected = { parsed: report.parsed, header: new Uint8Array(report.header) } as InspectedRpm;
  inspections.set(inspected, {
    ...report,
    parsed: structuredClone(report.parsed),
    header: new Uint8Array(report.header),
  });
  return inspected;
}

export function inspectionOf(inspected: InspectedRpm): RpmInspectionReport {
  const report = inspections.get(inspected);
  if (report === undefined) throw new FormatError('FORMAT_INVALID', 'paquet RPM non inspecté avant sa signature');
  return report;
}

export const sha256Hex = (data: Uint8Array): string => createHash('sha256').update(data).digest('hex');
