import { LockmasterError } from '#domain/errors.js';

// Flux des sondes de limites de clamd (clamd-probe.ts), archives tar produites à la volée sans rien écrire.
// Chacune place le fichier de test EICAR au-delà d'une limite de clamd : il n'est trouvé que si clamd analyse
// tout, ou signale le dépassement (AlertExceedsMax).

const BLOCK = 512;
const CHUNK = 64 * 1024;
/** En-têtes et fins d'archive des deux tar imbriqués de la sonde de taille, fichier de test compris. */
const SIZE_PROBE_OVERHEAD = 9 * BLOCK;
const END_OF_ARCHIVE = new Uint8Array(2 * BLOCK);

// Fichier de test standard EICAR, inoffensif, assemblé à l'exécution : écrit d'un bloc, il ferait réagir
// les antivirus des hôtes où Lockmaster est installé.
const EICAR_PARTS = ['X5O!P%@AP[4\\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-ANTIVIRUS', '-TEST-FILE!$H+H*'];

/** Fichier de test EICAR, assemblé à chaque appel (sondes des limites, échantillons du canari). */
export function eicarBytes(): Uint8Array {
  return new TextEncoder().encode(EICAR_PARTS.join(''));
}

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

/** Membre tar complet : en-tête, contenu, bourrage jusqu'au bloc suivant. */
export function tarMember(name: string, data: Uint8Array): Uint8Array {
  const member = new Uint8Array(BLOCK + paddedSize(data.length));
  member.set(tarHeader(name, data.length));
  member.set(data, BLOCK);
  return member;
}

/** Archive tar : les membres, puis les deux blocs nuls de fin. */
export function tarArchive(members: readonly Uint8Array[]): Uint8Array {
  return Buffer.concat([...members, END_OF_ARCHIVE]);
}

async function* zeros(size: number): AsyncGenerator<Uint8Array> {
  const chunk = new Uint8Array(CHUNK);
  for (let left = size; left > 0; left -= CHUNK) yield chunk.subarray(0, Math.min(CHUNK, left));
}

/**
 * Sonde de taille (MaxFileSize, MaxScanSize) : au plus `totalBytes` octets, un tar dont l'unique membre est un
 * tar (remplissage de zéros, puis le fichier de test).
 */
export async function* sizeProbeStream(totalBytes: number): AsyncGenerator<Uint8Array> {
  const eicar = eicarBytes();
  const padding = Math.floor((totalBytes - SIZE_PROBE_OVERHEAD) / BLOCK) * BLOCK;
  if (padding <= 0) throw new LockmasterError('CLAMAV_PROBE_INVALID', 'taille de sonde trop petite');
  const innerSize = BLOCK + padding + BLOCK + paddedSize(eicar.length) + END_OF_ARCHIVE.length;
  yield tarHeader('lockmaster-probe.tar', innerSize);
  yield tarHeader('padding.bin', padding);
  yield* zeros(padding);
  yield tarMember('eicar.com', eicar);
  yield END_OF_ARCHIVE;
  yield END_OF_ARCHIVE;
}

/**
 * Sonde de récursion (MaxRecursion) : `depth` tar imbriqués, le fichier de test dans le plus profond. Produit
 * en flux : les en-têtes de chaque niveau, le fichier de test, puis la fin de chaque archive, du plus profond
 * au plus haut. Taille d'une archive : en-tête de son membre, archive contenue, fin d'archive.
 */
export async function* depthProbeStream(depth: number): AsyncGenerator<Uint8Array> {
  const deepest = tarArchive([tarMember('eicar.com', eicarBytes())]);
  const sizes: number[] = [deepest.length];
  for (let level = depth - 1; level >= 2; level--) {
    sizes.unshift(BLOCK + (sizes[0] ?? 0) + END_OF_ARCHIVE.length);
  }
  for (let level = 1; level < depth; level++) {
    yield tarHeader(`level-${level}.tar`, sizes[level - 1] ?? 0);
  }
  yield deepest;
  for (let level = 1; level < depth; level++) yield END_OF_ARCHIVE;
}

/** Sonde du nombre de fichiers (MaxFiles) : `count` fichiers d'un octet, le fichier de test en dernier. */
export async function* filesProbeStream(count: number): AsyncGenerator<Uint8Array> {
  const filler = new Uint8Array([0x0a]);
  const batch: Uint8Array[] = [];
  let batchBytes = 0;
  for (let index = 1; index < count; index++) {
    const member = tarMember(`f${index}`, filler);
    batch.push(member);
    batchBytes += member.length;
    if (batchBytes >= CHUNK) {
      yield Buffer.concat(batch);
      batch.length = 0;
      batchBytes = 0;
    }
  }
  batch.push(tarMember('eicar.com', eicarBytes()), END_OF_ARCHIVE);
  yield Buffer.concat(batch);
}

/** Taille d'une sonde de `count` fichiers, pour la borner par la taille éprouvée. */
export function filesProbeBytes(count: number): number {
  return count * 2 * BLOCK + END_OF_ARCHIVE.length;
}
