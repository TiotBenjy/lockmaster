// Membre contrôle d'un .apk relu après un décalage de lecture (ADR-0017, décision 3). Le membre de
// signature n'est ni signé ni couvert par C: : quiconque le remplace (serveur de dépôt, miroir) peut faire
// relire à apk une tranche du membre contrôle, comme en-tête tar, comme ligne de .PKGINFO ou comme script
// (apk-tools 2.14, src/package.c). Le membre tel qu'il sera publié ne doit rien offrir à une telle
// relecture. Appliqué à tout .apk reçu : un échec est un refus de format, qu'aucune décision humaine ne lève.

import { FormatError } from '../common/errors.js';
import {
  CONTROL_FILES,
  isAllZeros,
  isStrictHeader,
  MAGIC_OFFSET,
  strictHeaderSize,
  TAR_BLOCK,
} from './control-header.js';

/** Ligne lisible comme une clé de .PKGINFO (`clé = valeur`, read_info_line d'apk). */
const PKGINFO_LINE = /^[a-z][a-z0-9_]* = /m;
/** Ligne lisible comme une ligne d'APKINDEX (`X:valeur`). */
const INDEX_LINE = /^[A-Za-z]:/m;
/** Dernière ligne de .PKGINFO écrite par abuild : rien après, saut de ligne final compris. */
const FINAL_DATAHASH = /(?:^|\n)datahash = [0-9a-f]{64}\n$/;
const DATAHASH_LINE = /^datahash/gm;
/** Substitution de commande, au cas où une valeur serait relue par un shell. */
const COMMAND_SUBSTITUTION = /[$`]/;
/** Date pax (secondes, fraction facultative), sans saut de ligne. */
const PAX_TIME = /^[0-9]{1,20}(?:\.[0-9]{1,9})?$/;
/**
 * Clés pax admises dans le contrôle : celles qu'écrit abuild (`atime`, `ctime`, relevées sur les paquets
 * officiels), `mtime`, et `path` et `size` réécrits à l'identique. Toute autre clé (`comment`, `uname`...)
 * accepterait un texte libre, sauts de ligne compris, qu'une lecture décalée prendrait pour une ligne de
 * .PKGINFO.
 */
const PAX_VALUES: ReadonlyMap<string, (value: string) => boolean> = new Map([
  ['atime', (value: string) => PAX_TIME.test(value)],
  ['ctime', (value: string) => PAX_TIME.test(value)],
  ['mtime', (value: string) => PAX_TIME.test(value)],
  ['size', (value: string) => /^[0-9]{1,20}$/.test(value)],
  ['path', (value: string) => CONTROL_FILES.has(value)],
]);
const PAX_LENGTH = /^([1-9][0-9]{0,6}) /;

const invalid = (reason: string): FormatError =>
  new FormatError('FORMAT_INVALID', `paquet APK : membre contrôle relisible après décalage (${reason})`);

export function checkControlMember(control: Uint8Array, files: ReadonlyMap<string, Uint8Array>): void {
  requireStrictHeaders(latin1(control));
  for (const [name, data] of files) {
    if (name === '.PKGINFO') requireSafePkgInfo(data);
    else requireNoMetadataLines(name, data);
  }
}

/**
 * Tout octet du membre est dans un en-tête strict, dans le contenu d'un fichier de contrôle (contrôlé
 * ensuite), dans un en-tête pax d'abuild, ou nul (bourrage) : une lecture décalée ne trouve aucun texte
 * libre. La magie tar n'apparaît qu'à sa place dans chaque en-tête. Le membre n'a pas de bloc de fin
 * (docs/03 §4.1) ; un bloc nul éventuel termine la lecture (`parseTar` impose des zéros ensuite).
 */
function requireStrictHeaders(control: string): void {
  const magicPositions = new Set<number>();
  let offset = 0;
  while (offset + TAR_BLOCK <= control.length) {
    const header = control.slice(offset, offset + TAR_BLOCK);
    if (isAllZeros(header)) break;
    if (!isStrictHeader(header)) throw invalid('en-tête hors de sa forme stricte');
    magicPositions.add(offset + MAGIC_OFFSET);
    const size = strictHeaderSize(header);
    const dataStart = offset + TAR_BLOCK;
    const next = dataStart + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
    if (!isAllZeros(control.slice(dataStart + size, next))) throw invalid('bourrage non nul');
    if (header[156] === 'x') requireAbuildPax(control.slice(dataStart, dataStart + size));
    offset = next;
  }
  for (let index = control.indexOf('ustar'); index >= 0; index = control.indexOf('ustar', index + 1)) {
    if (!magicPositions.has(index)) throw invalid('magie tar hors d un en-tête');
  }
}

/** Enregistrements `<longueur> <clé>=<valeur>\n` : clés et valeurs de `PAX_VALUES` seulement. */
function requireAbuildPax(records: string): void {
  let position = 0;
  while (position < records.length) {
    const length = PAX_LENGTH.exec(records.slice(position, position + 8));
    if (length === null) throw invalid('enregistrement pax illisible');
    const record = records.slice(position, position + Number(length[1]));
    const body = record.slice(length[0].length, -1);
    const equals = body.indexOf('=');
    const accepts = PAX_VALUES.get(body.slice(0, equals));
    const isComplete = record.length === Number(length[1]) && record.endsWith('\n');
    const isAccepted = isComplete && equals > 0 && accepts?.(body.slice(equals + 1)) === true;
    if (!isAccepted) throw invalid('clé pax hors de celles d abuild');
    position += record.length;
  }
}

function requireNoMetadataLines(name: string, data: Uint8Array): void {
  const text = latin1(data);
  if (PKGINFO_LINE.test(text) || INDEX_LINE.test(text)) throw invalid(`ligne de métadonnées dans ${name}`);
}

/**
 * Une relecture de .PKGINFO commence à son début : tronquée avant `datahash`, apk compare contrôle et
 * données ensemble à C: et échoue ; tronquée dans `datahash`, l'empreinte est fausse.
 */
function requireSafePkgInfo(pkginfo: Uint8Array): void {
  if (pkginfo.includes(0)) throw invalid('octet nul dans .PKGINFO');
  const text = latin1(pkginfo);
  if (!FINAL_DATAHASH.test(text)) throw invalid('datahash absent de la dernière ligne');
  if ((text.match(DATAHASH_LINE) ?? []).length !== 1) throw invalid('datahash répété');
  if (COMMAND_SUBSTITUTION.test(text)) throw invalid('substitution de commande dans .PKGINFO');
}

function latin1(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
}
