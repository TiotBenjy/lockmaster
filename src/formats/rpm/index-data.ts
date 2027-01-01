// Données d'index d'un RPM : ce que primary.xml, filelists.xml et other.xml demandent en plus des champs de
// contrôle et de la liste des fichiers. Mêmes sources que cr_package_from_header (createrepo_c,
// src/parsehdr.c) ; les filtres de publication, eux, sont appliqués à l'écriture du XML.

import type { RpmChangelog, RpmIndex, RpmIndexRelation, RpmRelationKind } from '#domain/package-index.types.js';
import { atNumber } from '../common/bytes.js';
import { FormatError } from '../common/errors.js';
import type { FormatLimits } from '../common/limits.js';
import type { RpmHeader } from './header.js';
import { DIRECTORY_TYPE, FILE_TYPE_MASK, perFile } from './inventory.js';
import type { RpmLayout } from './layout.js';
import { readRelations } from './relations.js';
import type { RawRelation } from './relations.types.js';
import { SIG, TAG } from './tags.js';
import { parseRpmEvr } from './version.js';
import { removeInvalidXmlCharacters } from './xml.js';

/** Défaut de `createrepo_c --changelog-limit`. */
const MAX_CHANGELOGS = 10;
/** RPMFILE_GHOST (include/rpm/rpmfiles.h). */
const GHOST_FLAG = 1 << 6;
/**
 * Drapeaux qui valent `pre="1"` pour createrepo_c : RPMSENSE_POSTTRANS, PREREQ, PRETRANS, SCRIPT_PRE et
 * SCRIPT_POST (include/rpm/rpmds.h).
 */
const PRE_FLAGS = (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9) | (1 << 10);
/** DEL et contrôles C1 : permis par XML 1.0, mais un client les enverrait au terminal. */
const TERMINAL_CONTROLS = /[\u007f-\u009f]/g;

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM : ${reason}`);

/** `files` : chemins déjà validés par readRpmMetadata, dans l'ordre de BASENAMES. */
export function readRpmIndex(layout: RpmLayout, files: readonly string[], limits: FormatLimits): RpmIndex {
  const { header, signature } = layout;
  const relations = (kind: RpmRelationKind): RpmIndexRelation[] =>
    readRelations(header, kind, limits).map((entry) => indexRelation(entry, kind));
  const unsignable: Pick<RpmIndex, 'payloadDigestMissing'> = header.has(TAG.PAYLOADDIGEST)
    ? {}
    : { payloadDigestMissing: true };
  return {
    format: 'rpm',
    headerRange: { start: layout.headerStart, end: layout.headerEnd },
    ...unsignable,
    buildTime: firstOf(header.uint32(TAG.BUILDTIME)),
    installedSize: firstOf([...header.uint64(TAG.LONGSIZE), ...header.uint32(TAG.SIZE)]),
    archiveSize: firstOf([...signature.uint64(SIG.LONGARCHIVESIZE), ...signature.uint32(SIG.PAYLOADSIZE)]),
    relations: {
      provides: relations('provides'),
      requires: relations('requires'),
      conflicts: relations('conflicts'),
      obsoletes: relations('obsoletes'),
      suggests: relations('suggests'),
      enhances: relations('enhances'),
      recommends: relations('recommends'),
      supplements: relations('supplements'),
    },
    ...fileTypes(header, files.length),
    changelogs: changelogs(header, limits),
  };
}

/** Première valeur, 0 pour un tag absent : c'est ce que publie createrepo_c. */
function firstOf(values: readonly number[]): number {
  return values[0] ?? 0;
}

function indexRelation({ relation, flags }: RawRelation, kind: RpmRelationKind): RpmIndexRelation {
  const isPre = kind === 'requires' && (flags & PRE_FLAGS) !== 0;
  const marker: Pick<RpmIndexRelation, 'pre'> = isPre ? { pre: true } : {};
  if (relation.operator === undefined || relation.version === undefined) return { name: relation.name, ...marker };
  const { epoch, version, release } = parseRpmEvr(relation.version);
  const versioned = { name: relation.name, operator: relation.operator, epoch, version, ...marker };
  if (release === '') return versioned;
  return { ...versioned, release };
}

/** Un dossier `%ghost` est publié comme dossier : createrepo_c teste le mode avant le drapeau. */
function fileTypes(header: RpmHeader, count: number): Pick<RpmIndex, 'directories' | 'ghosts'> {
  const modes = perFile(header.uint16(TAG.FILEMODES), count, 'FILEMODES', false);
  const flags = perFile(header.uint32(TAG.FILEFLAGS), count, 'FILEFLAGS', true);
  const directories: number[] = [];
  const ghosts: number[] = [];
  for (let position = 0; position < count; position += 1) {
    const isDirectory = (atNumber(modes, position) & FILE_TYPE_MASK) === DIRECTORY_TYPE;
    const isGhost = ((flags[position] ?? 0) & GHOST_FLAG) !== 0;
    if (isDirectory) directories.push(position);
    else if (isGhost) ghosts.push(position);
  }
  return { directories, ghosts };
}

/**
 * Changelogs les plus récents (rpmbuild les écrit du plus récent au plus ancien). Texte informatif : un
 * caractère interdit en XML, U+007F ou un contrôle C1 est retiré et un texte trop long est coupé, sans
 * refuser le paquet.
 */
function changelogs(header: RpmHeader, limits: FormatLimits): RpmChangelog[] {
  const times = header.uint32(TAG.CHANGELOGTIME);
  const authors = header.strings(TAG.CHANGELOGNAME);
  const texts = header.strings(TAG.CHANGELOGTEXT);
  if (authors.length !== times.length || texts.length !== times.length) throw invalid('changelogs incohérents');
  return times.slice(0, MAX_CHANGELOGS).map((time, index) => ({
    author: boundedText(String(authors[index]), limits.maxFieldBytes),
    time,
    text: boundedText(String(texts[index]), limits.maxFieldBytes),
  }));
}

/** Texte coupé à `maxBytes` octets d'UTF-8 au plus, sans couper un caractère (encodeInto s'arrête avant). */
function boundedText(text: string, maxBytes: number): string {
  const clean = removeInvalidXmlCharacters(text).replace(TERMINAL_CONTROLS, '');
  if (Buffer.byteLength(clean) <= maxBytes) return clean;
  const { read } = new TextEncoder().encodeInto(clean, new Uint8Array(maxBytes));
  return clean.slice(0, read);
}
