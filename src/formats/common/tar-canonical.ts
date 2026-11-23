// Tar canonique : la seule forme de tar que le signataire accepte de signer (ADR-0009) et que la
// publication APK produit (docs/03 §4.3). En-têtes ustar POSIX (IEEE Std 1003.1-2017, « ustar
// Interchange Format ») aux champs fixes : fichiers ordinaires seulement, propriétaire root (0), date
// nulle, aucun en-tête étendu, bourrage nul. apk lit les membres gzip d'un .apk ou d'un APKINDEX.tar.gz
// comme un seul flux tar, alors que la signature ne couvre qu'un membre : un membre précédent non signé
// peut décaler la lecture d'apk dans le membre signé. La magie « ustar » n'apparaît donc qu'à la place
// prévue de chaque en-tête : une lecture décalée ne trouve aucun en-tête valide.

import { FormatError } from './errors.js';
import type { TarEntry } from './tar.js';

export interface CanonicalTarEntry {
  readonly path: string;
  readonly mode: number;
  readonly data: Uint8Array;
}

const BLOCK = 512;
const MAGIC_OFFSET = 257;
const MAGIC = Buffer.from('ustar', 'latin1');
const PATH = /^[A-Za-z0-9._+@-]{1,99}$/;
const MODES = new Set([0o644, 0o755]);

const octal = (value: number, width: number): string => `${value.toString(8).padStart(width - 1, '0')}\0`;

function header(entry: CanonicalTarEntry): Buffer {
  if (!PATH.test(entry.path) || !MODES.has(entry.mode) || entry.data.length >= 8 ** 11) {
    throw new FormatError('FORMAT_INVALID', 'tar canonique : entrée non représentable');
  }
  const block = Buffer.alloc(BLOCK);
  block.write(entry.path, 0, 'latin1');
  block.write(octal(entry.mode, 8), 100, 'latin1');
  block.write(octal(0, 8), 108, 'latin1');
  block.write(octal(0, 8), 116, 'latin1');
  block.write(octal(entry.data.length, 12), 124, 'latin1');
  block.write(octal(0, 12), 136, 'latin1');
  block.write('0', 156, 'latin1');
  block.write('ustar\x0000', MAGIC_OFFSET, 'latin1');
  block.write('root', 265, 'latin1');
  block.write('root', 297, 'latin1');
  block.write(octal(0, 8), 329, 'latin1');
  block.write(octal(0, 8), 337, 'latin1');
  // Somme de contrôle : champ compté comme huit espaces, puis six chiffres octaux, NUL et espace.
  block.fill(0x20, 148, 156);
  const sum = block.reduce((total, byte) => total + byte, 0);
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'latin1');
  return block;
}

/** Tar canonique des entrées, avec ou sans les deux blocs nuls de fin (le contrôle apk n'en a pas). */
export function writeCanonicalTar(entries: readonly CanonicalTarEntry[], options: { endMarker: boolean }): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const entry of entries) {
    parts.push(header(entry), entry.data, Buffer.alloc((BLOCK - (entry.data.length % BLOCK)) % BLOCK));
  }
  if (options.endMarker) parts.push(Buffer.alloc(2 * BLOCK));
  return Buffer.concat(parts);
}

/**
 * Vrai si `data` est exactement le tar canonique des entrées lues (fichiers ordinaires) et si la magie
 * « ustar » n'y figure qu'aux en-têtes. Toute autre forme (champ non lu, bourrage, pax) est refusée.
 */
export function isCanonicalTar(
  data: Uint8Array,
  entries: readonly TarEntry[],
  options: { endMarker: boolean },
): boolean {
  if (entries.some((entry) => entry.type !== 'file')) return false;
  let expected: Uint8Array;
  try {
    expected = writeCanonicalTar(entries, options);
  } catch {
    return false;
  }
  if (!Buffer.from(data.buffer, data.byteOffset, data.byteLength).equals(expected)) return false;
  const allowed = new Set<number>();
  let offset = 0;
  for (const entry of entries) {
    allowed.add(offset + MAGIC_OFFSET);
    offset += BLOCK + Math.ceil(entry.data.length / BLOCK) * BLOCK;
  }
  const bytes = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  for (let found = bytes.indexOf(MAGIC); found >= 0; found = bytes.indexOf(MAGIC, found + 1)) {
    if (!allowed.has(found)) return false;
  }
  return true;
}
