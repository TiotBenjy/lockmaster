// Membre contrôle d'un .apk relu après un décalage de lecture (ADR-0017, décision 3). Le membre de
// signature n'est ni signé ni couvert par C: : quiconque le remplace (serveur de dépôt, miroir) peut faire
// relire à apk une tranche du membre contrôle, comme en-tête tar, comme ligne de .PKGINFO ou comme script
// (apk-tools 2.14, src/package.c). Le membre tel qu'il sera publié ne doit rien offrir à une telle
// relecture. Appliqué à tout .apk reçu : un échec est un refus de format, qu'aucune décision humaine ne lève.

import { FormatError } from '../common/errors.js';
import { isStrictHeader, isZeroBlock, MAGIC_OFFSET, strictHeaderSize, TAR_BLOCK } from './control-header.js';

/** Ligne lisible comme une clé de .PKGINFO (`clé = valeur`, read_info_line d'apk). */
const PKGINFO_LINE = /^[a-z][a-z0-9_]* = /m;
/** Ligne lisible comme une ligne d'APKINDEX (`X:valeur`). */
const INDEX_LINE = /^[A-Za-z]:/m;
/** Dernière ligne de .PKGINFO écrite par abuild : rien après, saut de ligne final compris. */
const FINAL_DATAHASH = /(?:^|\n)datahash = [0-9a-f]{64}\n$/;
const DATAHASH_LINE = /^datahash/gm;
/** Substitution de commande, au cas où une valeur serait relue par un shell. */
const COMMAND_SUBSTITUTION = /[$`]/;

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
 * Chaque en-tête est strict, et la magie tar n'apparaît qu'à sa place dans chacun : une lecture décalée
 * ne retrouve aucun en-tête caché dans un fichier de contrôle. Le membre n'a pas de bloc de fin (docs/03
 * §4.1) ; un bloc nul éventuel termine la lecture.
 */
function requireStrictHeaders(control: string): void {
  const magicPositions = new Set<number>();
  let offset = 0;
  while (offset + TAR_BLOCK <= control.length) {
    const header = control.slice(offset, offset + TAR_BLOCK);
    if (isZeroBlock(header)) break;
    if (!isStrictHeader(header)) throw invalid('en-tête hors de sa forme stricte');
    magicPositions.add(offset + MAGIC_OFFSET);
    offset += TAR_BLOCK + Math.ceil(strictHeaderSize(header) / TAR_BLOCK) * TAR_BLOCK;
  }
  for (let index = control.indexOf('ustar'); index >= 0; index = control.indexOf('ustar', index + 1)) {
    if (!magicPositions.has(index)) throw invalid('magie tar hors d un en-tête');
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
