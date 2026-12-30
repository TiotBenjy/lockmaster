// En-têtes du membre contrôle d'un .apk sous leur forme stricte (ADR-0017, décision 3 et précision du
// 2026-12-19) : aucun octet libre qu'une lecture décalée d'apk pourrait prendre pour une seconde magie
// tar, un lien, un nom d'utilisateur exotique ou le début d'un script.

/** Scripts exécutés par apk, dans l'ordre de apk_script_types (src/package.c) ; seul autre fichier : `.PKGINFO`. */
export const APK_SCRIPTS = [
  '.pre-install',
  '.post-install',
  '.pre-deinstall',
  '.post-deinstall',
  '.pre-upgrade',
  '.post-upgrade',
  '.trigger',
] as const;
export const CONTROL_FILES: ReadonlySet<string> = new Set<string>(['.PKGINFO', ...APK_SCRIPTS]);

export const TAR_BLOCK = 512;
/** Position de la magie dans un en-tête tar (5 octets `ustar` comparés par apk, src/tar.c). */
export const MAGIC_OFFSET = 257;
// Les en-têtes pax de GNU tar s'appellent `%d/PaxHeaders.%p/%f` par défaut, `%d/PaxHeaders/%f` chez abuild
// (exthdr.name).
const PAX_NAME = new RegExp(
  `^(?:\\./)?PaxHeaders(?:\\.[0-9]+)?/(?:${[...CONTROL_FILES].map((name) => name.replaceAll('.', '\\.')).join('|')})$`,
);
const OCTAL_FIELD = /^[0-7 \0]*$/;
const USER_NAME = /^[a-z0-9_-]*$/;
const ZEROS = /^\0*$/;
/** Magie POSIX (`ustar\0` + `00`) ou GNU (`ustar ` + ` \0`). */
const MAGIC = new Set(['ustar\u000000', 'ustar  \0']);

/**
 * En-tête (512 octets lus en latin1) d'un fichier de contrôle ou de son en-tête pax : noms exacts,
 * nombres octaux, noms d'utilisateur en minuscules, une seule magie, zéros partout ailleurs.
 */
export function isStrictHeader(header: string): boolean {
  const name = fieldText(header, 0, 100);
  const type = header[156];
  const nameAllowed =
    type === 'x' ? PAX_NAME.test(name ?? '') : (type === '0' || type === '\0') && CONTROL_FILES.has(name ?? '');
  return (
    nameAllowed &&
    // Une seule magie : une seconde (dans uname ou gname) ferait lire à apk un en-tête décalé dans ce bloc.
    header.indexOf('ustar') === MAGIC_OFFSET &&
    header.lastIndexOf('ustar') === MAGIC_OFFSET &&
    OCTAL_FIELD.test(header.slice(100, 156)) &&
    OCTAL_FIELD.test(header.slice(329, 345)) &&
    MAGIC.has(header.slice(257, 265)) &&
    USER_NAME.test(fieldText(header, 265, 297) ?? '!') &&
    USER_NAME.test(fieldText(header, 297, 329) ?? '!') &&
    ZEROS.test(header.slice(157, 257)) &&
    ZEROS.test(header.slice(345, 512))
  );
}

/** Octets tous nuls (bloc de fin d'archive, bourrage). */
export function isAllZeros(bytes: string): boolean {
  return ZEROS.test(bytes);
}

/** Taille déclarée par un en-tête strict (champ octal ; espaces et nuls de remplissage ignorés). */
export function strictHeaderSize(header: string): number {
  const digits = header.slice(124, 136).replace(/[ \0]/g, '');
  if (digits === '') return 0;
  return Number.parseInt(digits, 8);
}

/** Texte d'un champ jusqu'à son premier nul, à condition que le reste ne soit que des nuls. */
function fieldText(header: string, start: number, end: number): string | undefined {
  const field = header.slice(start, end);
  const nul = field.indexOf('\0');
  if (nul < 0) return field;
  return ZEROS.test(field.slice(nul)) ? field.slice(0, nul) : undefined;
}
