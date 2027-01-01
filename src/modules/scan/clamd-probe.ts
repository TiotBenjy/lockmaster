import { LockmasterError } from '#domain/errors.js';
import type { ClamdLimitsProbe, ClamdLimitsResult, ClamdProbeOptions } from './clamd-probe.types.js';
import { depthProbeStream, filesProbeBytes, filesProbeStream, sizeProbeStream } from './clamd-probe-streams.js';
import type { MalwareScanner } from './types.js';

// Sonde des limites de clamd (docs/04 §2.3). Au-delà de MaxFileSize, MaxScanSize, MaxRecursion ou MaxFiles,
// clamd répond « OK » sans avoir tout analysé, sauf avec `AlertExceedsMax yes`. Trois sondes placent le
// fichier de test EICAR au-delà de chacune de ces limites :
//   - taille : un flux de max_stream_bytes octets ;
//   - récursion : des tar imbriqués plus profonds que le plus grand MaxRecursion admis par clamd ;
//   - fichiers : plus de fichiers qu'un paquet admis n'en contient (limits.maxInstalledFiles).
// Seuls FOUND (le fichier de test, ou l'alerte Heuristics.Limits) prouvent que clamd analyse tout ou signale
// le dépassement ; « OK » déclare clamd dangereux et aucun paquet ne passe l'antivirus. StreamMaxLength plus
// bas que max_stream_bytes : la sonde de taille recommence à la moitié, et la preuve ne vaut que jusqu'à la
// taille éprouvée (`probedBytes`) : GatedMalwareScanner refuse tout flux plus long.

/** Plus petite taille éprouvée : en dessous, clamd refuserait presque tout paquet. */
export const MIN_PROBE_BYTES = 1024 * 1024;
/**
 * Profondeur de la sonde de récursion. clamd n'a pas de plafond à MaxRecursion : la sonde prouve que clamd
 * signale le dépassement, ou qu'il ouvre au moins PROBE_DEPTH niveaux (e2e : MaxRecursion 1000 sans alerte
 * est refusé, test/e2e/scan/clamd-limits.test.ts). Un MaxRecursion plus haut sans AlertExceedsMax passerait
 * la sonde : la configuration livrée active l'alerte (deploy/clamav/clamd.conf).
 */
export const PROBE_DEPTH = 1024;

function codeOf(error: unknown): string | undefined {
  return error instanceof LockmasterError ? error.code : undefined;
}

/** Une sonde : verdict, ou undefined si clamd refuse un flux aussi long (seule la sonde de taille y survit). */
async function probeWith(
  scanner: MalwareScanner,
  probe: ClamdLimitsProbe,
  stream: AsyncIterable<Uint8Array>,
  probedBytes: number,
  signal?: AbortSignal,
): Promise<ClamdLimitsResult | undefined> {
  try {
    const verdict = await scanner.scan(stream, signal);
    if (verdict.status === 'found') return { status: 'verified', probedBytes, probe };
    return { status: 'unsafe', probedBytes, probe };
  } catch (error) {
    const code = codeOf(error);
    if (code === 'CLAMAV_LIMITS_EXCEEDED') return { status: 'verified', probedBytes, probe };
    if (code === 'CLAMAV_STREAM_TOO_LARGE') return undefined;
    return { status: 'unverified', probedBytes, probe, code: code ?? 'CLAMAV_PROBE_FAILED' };
  }
}

async function probeSize(scanner: MalwareScanner, maxBytes: number, signal?: AbortSignal): Promise<ClamdLimitsResult> {
  for (let size = maxBytes; size >= MIN_PROBE_BYTES; size = Math.floor(size / 2)) {
    const result = await probeWith(scanner, 'size', sizeProbeStream(size), size, signal);
    if (result !== undefined) return result;
  }
  return { status: 'unsafe', probedBytes: MIN_PROBE_BYTES, probe: 'size', code: 'CLAMAV_STREAM_LIMIT_TOO_SMALL' };
}

/** Fichiers de la sonde : un de plus qu'un paquet admis, dans la limite de la taille éprouvée. */
function filesProbeCount(maxFiles: number, probedBytes: number): number {
  let count = maxFiles + 1;
  if (filesProbeBytes(count) > probedBytes) {
    // Chaque fichier de la sonde occupe deux blocs (en-tête et un octet) : au plus ce que la taille
    // éprouvée laisse passer. Borne approchée : un fichier vide n'occupe qu'un bloc (docs/04 §2.3).
    count = Math.floor((probedBytes - filesProbeBytes(0)) / (filesProbeBytes(1) - filesProbeBytes(0)));
  }
  return Math.max(1, count);
}

/** Sonde de récursion ou de fichiers : un refus de longueur y est un échec, la taille étant déjà éprouvée. */
async function probeStructure(
  scanner: MalwareScanner,
  probe: ClamdLimitsProbe,
  stream: AsyncIterable<Uint8Array>,
  probedBytes: number,
  signal?: AbortSignal,
): Promise<ClamdLimitsResult> {
  const result = await probeWith(scanner, probe, stream, probedBytes, signal);
  return result ?? { status: 'unsafe', probedBytes, probe, code: 'CLAMAV_STREAM_TOO_LARGE' };
}

/** Éprouve la taille, la récursion et le nombre de fichiers ; le premier échec donne le résultat. */
export async function probeClamdLimits(
  scanner: MalwareScanner,
  options: ClamdProbeOptions,
  signal?: AbortSignal,
): Promise<ClamdLimitsResult> {
  const size = await probeSize(scanner, options.maxStreamBytes, signal);
  if (size.status !== 'verified') return size;
  const { probedBytes } = size;
  const depth = await probeStructure(scanner, 'depth', depthProbeStream(PROBE_DEPTH), probedBytes, signal);
  if (depth.status !== 'verified') return depth;
  const count = filesProbeCount(options.maxFiles, probedBytes);
  const files = await probeStructure(scanner, 'files', filesProbeStream(count), probedBytes, signal);
  if (files.status !== 'verified') return files;
  return size;
}
