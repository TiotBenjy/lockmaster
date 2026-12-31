import { LockmasterError } from '#domain/errors.js';
import type { ClamdLimitsResult } from './clamd-probe.types.js';
import type { MalwareScanner } from './types.js';

// Sonde des limites de clamd (docs/04 §2.3) : au-delà de MaxFileSize ou MaxScanSize, clamd répond « OK »
// sans avoir tout analysé, sauf avec `AlertExceedsMax yes`. La sonde envoie un flux de la taille maximale
// admise (scanners.clamav.max_stream_bytes) : une archive tar dont l'unique membre est lui-même une archive
// tar (remplissage, puis le fichier de test EICAR). Le fichier de test n'est trouvé que si le membre entier
// est analysé ; une limite plus basse sans alerte le saute ou s'arrête avant, et la réponse est « OK ».
//   - FOUND (EICAR ou alerte de dépassement Heuristics.Limits) : limites sûres ;
//   - « OK » : clamd tairait un contenu non analysé -> aucun paquet ne passe l'antivirus ;
//   - StreamMaxLength plus bas : tout flux plus long échouera (fail closed), la sonde recommence à la
//     moitié de la taille pour éprouver MaxFileSize et MaxScanSize sous cette limite.

const BLOCK = 512;
const CHUNK = 64 * 1024;
/** Plus petite taille éprouvée : en dessous, clamd refuserait presque tout paquet. */
export const MIN_PROBE_BYTES = 1024 * 1024;
/** En-têtes et fins d'archive des deux tar imbriqués, fichier de test compris. */
const PROBE_OVERHEAD = 9 * BLOCK;

// Fichier de test standard EICAR, inoffensif, assemblé à l'exécution : écrit d'un bloc, il ferait réagir
// les antivirus des hôtes où Lockmaster est installé.
const EICAR_PARTS = ['X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-ANTIVIRUS', '-TEST-FILE!$H+H*'];

function writeField(header: Uint8Array, offset: number, length: number, value: string): void {
  header.set(new TextEncoder().encode(value).subarray(0, length), offset);
}

/** Taille en octal sur 11 chiffres : jusqu'à 8 Gio, au-delà de toute limite de clamd (4 Gio). */
function tarHeader(name: string, size: number): Uint8Array {
  const header = new Uint8Array(BLOCK);
  writeField(header, 0, 100, name);
  writeField(header, 100, 8, '0000644\0');
  writeField(header, 108, 8, '0000000\0');
  writeField(header, 116, 8, '0000000\0');
  writeField(header, 124, 12, `${size.toString(8).padStart(11, '0')}\0`);
  writeField(header, 136, 12, '00000000000\0');
  writeField(header, 148, 8, '        ');
  writeField(header, 156, 1, '0');
  writeField(header, 257, 8, 'ustar\u000000');
  const checksum = header.reduce((sum, byte) => sum + byte, 0);
  writeField(header, 148, 8, `${checksum.toString(8).padStart(6, '0')}\0 `);
  return header;
}

function paddedSize(size: number): number {
  return Math.ceil(size / BLOCK) * BLOCK;
}

async function* zeros(size: number): AsyncGenerator<Uint8Array> {
  const chunk = new Uint8Array(CHUNK);
  for (let left = size; left > 0; left -= CHUNK) yield chunk.subarray(0, Math.min(CHUNK, left));
}

/** Flux de sonde d'au plus `totalBytes` octets, produit à la volée sans rien écrire. */
export async function* limitsProbeStream(totalBytes: number): AsyncGenerator<Uint8Array> {
  const eicar = new TextEncoder().encode(EICAR_PARTS.join(''));
  const padding = Math.floor((totalBytes - PROBE_OVERHEAD) / BLOCK) * BLOCK;
  if (padding <= 0) throw new LockmasterError('CLAMAV_PROBE_INVALID', 'taille de sonde trop petite');
  const innerSize = BLOCK + padding + BLOCK + paddedSize(eicar.length) + 2 * BLOCK;
  yield tarHeader('lockmaster-probe.tar', innerSize);
  yield tarHeader('padding.bin', padding);
  yield* zeros(padding);
  yield tarHeader('eicar.com', eicar.length);
  const eicarBlock = new Uint8Array(paddedSize(eicar.length));
  eicarBlock.set(eicar);
  yield eicarBlock;
  yield* zeros(2 * BLOCK);
  yield* zeros(2 * BLOCK);
}

function codeOf(error: unknown): string | undefined {
  return error instanceof LockmasterError ? error.code : undefined;
}

/** Une sonde à une taille donnée : verdict, ou undefined si clamd refuse un flux aussi long. */
async function probeAt(
  scanner: MalwareScanner,
  size: number,
  signal?: AbortSignal,
): Promise<ClamdLimitsResult | undefined> {
  try {
    const verdict = await scanner.scan(limitsProbeStream(size), signal);
    if (verdict.status === 'found') return { status: 'verified', probedBytes: size };
    return { status: 'unsafe', probedBytes: size };
  } catch (error) {
    const code = codeOf(error);
    if (code === 'CLAMAV_LIMITS_EXCEEDED') return { status: 'verified', probedBytes: size };
    if (code === 'CLAMAV_STREAM_TOO_LARGE') return undefined;
    return { status: 'unverified', probedBytes: size, code: code ?? 'CLAMAV_PROBE_FAILED' };
  }
}

/** Éprouve les limites de clamd à partir de `maxBytes`, en divisant par deux tant qu'il refuse la longueur. */
export async function probeClamdLimits(
  scanner: MalwareScanner,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<ClamdLimitsResult> {
  for (let size = maxBytes; size >= MIN_PROBE_BYTES; size = Math.floor(size / 2)) {
    const result = await probeAt(scanner, size, signal);
    if (result !== undefined) return result;
  }
  return { status: 'unsafe', probedBytes: MIN_PROBE_BYTES, code: 'CLAMAV_STREAM_LIMIT_TOO_SMALL' };
}
