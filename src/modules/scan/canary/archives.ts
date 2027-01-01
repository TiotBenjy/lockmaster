import type { CpioFile } from './types.js';

// Archives des échantillons du canari, écrites en mémoire : `ar` (enveloppe d'un .deb, deb(5)) et cpio
// « newc » (payload d'un RPM, magie 070701). Les tar viennent des sondes de clamd (clamd-probe-streams.ts).

const AR_MAGIC = '!<arch>\n';
const CPIO_MAGIC = '070701';
const CPIO_HEADER_BYTES = 110;
const CPIO_TRAILER = 'TRAILER!!!';
const REGULAR_FILE_MODE = 0o100644;

/** Champ d'en-tête ar : texte complété d'espaces à sa largeur. */
function arField(value: string, width: number): string {
  return value.padEnd(width, ' ');
}

/** En-tête de 60 octets : nom, date, uid, gid, mode, taille, puis la magie de fin (accent grave, saut de ligne). */
function arHeader(name: string, size: number): Buffer {
  const fields = [arField(name, 16), arField('0', 12), arField('0', 6), arField('0', 6), arField('100644', 8)];
  return Buffer.from(`${fields.join('')}${arField(String(size), 10)}\`\n`, 'latin1');
}

/** Archive ar : chaque membre aligné sur 2 octets par un `\n`. */
export function arArchive(members: readonly { name: string; data: Uint8Array }[]): Uint8Array {
  const parts: Uint8Array[] = [Buffer.from(AR_MAGIC, 'latin1')];
  for (const member of members) {
    parts.push(arHeader(member.name, member.data.length), member.data);
    if (member.data.length % 2 === 1) parts.push(Buffer.from('\n', 'latin1'));
  }
  return Buffer.concat(parts);
}

/** Bourrage cpio newc : en-tête et nom, puis données, alignés sur 4 octets. */
function cpioPadding(length: number): Buffer {
  return Buffer.alloc((4 - (length % 4)) % 4);
}

/** Entrée newc : 13 champs hexadécimaux de 8 caractères (inode, mode, uid, gid, nlink, mtime, taille...). */
function cpioEntry(inode: number, name: string, data: Uint8Array, mode: number): Buffer {
  const nameBytes = Buffer.from(`${name}\0`, 'latin1');
  const fields = [inode, mode, 0, 0, 1, 0, data.length, 0, 0, 0, 0, nameBytes.length, 0];
  const header = `${CPIO_MAGIC}${fields.map((value) => value.toString(16).padStart(8, '0')).join('')}`;
  return Buffer.concat([
    Buffer.from(header, 'latin1'),
    nameBytes,
    cpioPadding(CPIO_HEADER_BYTES + nameBytes.length),
    data,
    cpioPadding(data.length),
  ]);
}

/** Archive cpio newc de fichiers ordinaires, terminée par l'entrée TRAILER!!!. */
export function cpioArchive(files: readonly CpioFile[]): Uint8Array {
  const entries = files.map((file, index) => cpioEntry(index + 1, file.name, file.data, REGULAR_FILE_MODE));
  entries.push(cpioEntry(files.length + 1, CPIO_TRAILER, new Uint8Array(0), 0));
  return Buffer.concat(entries);
}
