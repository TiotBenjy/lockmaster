// Relations d'un en-tête RPM : trois tableaux parallèles (noms, drapeaux RPMSENSE, versions). Source des
// drapeaux : include/rpm/rpmds.h de rpm 4.19.1.

import type { RpmRelationKind, RpmVersionOperator } from '#domain/package-index.types.js';
import { atNumber } from '../common/bytes.js';
import { FormatError } from '../common/errors.js';
import type { FormatLimits } from '../common/limits.js';
import { hasForbiddenCharacter } from '../common/text.js';
import type { RpmHeader } from './header.js';
import type { RawRelation } from './relations.types.js';
import { TAG } from './tags.js';
import { parseRpmEvr } from './version.js';
import { escapedXmlBytes } from './xml.js';

interface RelationTags {
  readonly name: number;
  readonly flags: number;
  readonly version: number;
}

const RELATION_TAGS: Readonly<Record<RpmRelationKind, RelationTags>> = {
  provides: { name: TAG.PROVIDENAME, flags: TAG.PROVIDEFLAGS, version: TAG.PROVIDEVERSION },
  requires: { name: TAG.REQUIRENAME, flags: TAG.REQUIREFLAGS, version: TAG.REQUIREVERSION },
  conflicts: { name: TAG.CONFLICTNAME, flags: TAG.CONFLICTFLAGS, version: TAG.CONFLICTVERSION },
  obsoletes: { name: TAG.OBSOLETENAME, flags: TAG.OBSOLETEFLAGS, version: TAG.OBSOLETEVERSION },
  suggests: { name: TAG.SUGGESTNAME, flags: TAG.SUGGESTFLAGS, version: TAG.SUGGESTVERSION },
  enhances: { name: TAG.ENHANCENAME, flags: TAG.ENHANCEFLAGS, version: TAG.ENHANCEVERSION },
  recommends: { name: TAG.RECOMMENDNAME, flags: TAG.RECOMMENDFLAGS, version: TAG.RECOMMENDVERSION },
  supplements: { name: TAG.SUPPLEMENTNAME, flags: TAG.SUPPLEMENTFLAGS, version: TAG.SUPPLEMENTVERSION },
};

/** RPMSENSE_LESS (2), GREATER (4), EQUAL (8) ; RPMSENSE_SENSEMASK = 15. */
const SENSES: ReadonlyMap<number, RpmVersionOperator> = new Map([
  [2, 'lt'],
  [10, 'le'],
  [8, 'eq'],
  [12, 'ge'],
  [4, 'gt'],
]);
const SENSE_MASK = 15;

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM : ${reason}`);

/**
 * Totaux des huit listes, nombre et octets : bornée seule, chaque liste laisserait un paquet en porter huit
 * fois plus. Refus au premier dépassement, sans parcourir le reste.
 */
export function checkRelationTotals(header: RpmHeader, limits: FormatLimits): void {
  const maxXmlBytes = limits.rpmMaxRelationsXmlBytes;
  let count = 0;
  let xmlBytes = 0;
  for (const tags of Object.values(RELATION_TAGS)) {
    const names = header.strings(tags.name);
    count += names.length;
    if (count > limits.rpmMaxRelations) throw tooManyRelations();
    for (const texts of [names, header.strings(tags.version)]) {
      for (const text of texts) {
        xmlBytes += escapedXmlBytes(text, 'attribute', maxXmlBytes - xmlBytes);
        if (xmlBytes > maxXmlBytes) throw tooManyRelations();
      }
    }
  }
}

function tooManyRelations(): FormatError {
  return new FormatError('FORMAT_LIMIT_EXCEEDED', 'paquet RPM : trop de relations, ou noms trop longs au total');
}

/** Noms, drapeaux et versions de même longueur ; opérateur et version présents ensemble. */
export function readRelations(header: RpmHeader, kind: RpmRelationKind, limits: FormatLimits): RawRelation[] {
  const tags = RELATION_TAGS[kind];
  const names = header.strings(tags.name);
  const flags = header.uint32(tags.flags);
  const versions = header.strings(tags.version);
  if (names.length === 0) return [];
  if (flags.length !== names.length || versions.length !== names.length) throw invalid('relations incohérentes');
  return names.map((name, index) => {
    if (name === '' || Buffer.byteLength(name) > limits.maxFieldBytes || hasForbiddenCharacter(name)) {
      throw invalid('nom de relation');
    }
    const flag = atNumber(flags, index);
    const sense = flag & SENSE_MASK;
    const version = String(versions[index]);
    if (sense === 0 && version === '') return { relation: { name }, flags: flag };
    const operator = SENSES.get(sense);
    if (operator === undefined || version === '') throw invalid('sens de comparaison');
    // Une seule valeur démesurée rend primary.xml illisible pour libxml2, donc tout le dépôt pour dnf.
    if (Buffer.byteLength(version) > limits.rpmMaxRelationVersionBytes) {
      throw new FormatError('FORMAT_LIMIT_EXCEEDED', 'en-tête RPM : version de relation trop longue');
    }
    parseRpmEvr(version);
    return { relation: { name, operator, version }, flags: flag };
  });
}
