import type { RpmRelationKind } from '#domain/package-index.types.js';
import { type RpmSpec, type RpmTag, TYPE } from './builders/rpm.js';

// Paquet RPM à toutes les limites de src/formats/common/limits.ts à la fois, accepté par le parseur. Les
// valeurs sont écrites en clair : relever une limite sans revoir ce paquet laisserait le cas extrême sans
// test. Les chemins passent par `bin/`, donc figurent aussi dans primary.xml (cr_is_primary).

const FILES = 500_000;
/** Chemins de 4096 octets ; les autres en font 134, pour un total juste sous 64 Mio. */
const LONG_PATHS = 27;
const RELATIONS = 100_000;
const FIELD_BYTES = 65_536;
const VERSION_BYTES = 1024;
/** Autres noms : longs, mais l'en-tête entier doit tenir dans rpmMaxStoreBytes. */
const NAME_BYTES = 300;
const MODE_FILE = 0o100644;
const MODE_DIRECTORY = 0o040755;

/** Tags (nom, drapeaux, version) des huit listes de relations (rpmtag.h). */
const RELATION_TAGS: Readonly<Record<RpmRelationKind, readonly [number, number, number]>> = {
  provides: [1047, 1112, 1113],
  requires: [1049, 1048, 1050],
  conflicts: [1054, 1053, 1055],
  obsoletes: [1090, 1114, 1115],
  recommends: [5046, 5048, 5047],
  suggests: [5049, 5051, 5050],
  supplements: [5052, 5054, 5053],
  enhances: [5055, 5057, 5056],
};
const KINDS = Object.keys(RELATION_TAGS) as RpmRelationKind[];

const numbers = (length: number): number[] => Array.from({ length }, (_, index) => index);

function relationTags(kind: RpmRelationKind): RpmTag[] {
  const [name, flags, version] = RELATION_TAGS[kind];
  const list = numbers(RELATIONS / KINDS.length);
  const names = list.map((index) => {
    const prefix = `${kind}-${index}-`;
    // Première entrée : la plus longue admise, en caractères que l'XML écrit sur cinq.
    return index === 0 ? prefix.padEnd(FIELD_BYTES, '&') : prefix.padEnd(NAME_BYTES, 'n');
  });
  const versions = list.map((index) => (index === 0 ? '1'.repeat(VERSION_BYTES) : '1.0-1'));
  return [
    { tag: name, type: TYPE.STRING_ARRAY, value: names },
    { tag: flags, type: TYPE.INT32, value: list.map(() => 8) },
    { tag: version, type: TYPE.STRING_ARRAY, value: versions },
  ];
}

/** `filler` : caractère des chemins ; `&` donne le plus gros XML possible. */
function fileTags(filler: string): RpmTag[] {
  const shared = `/srv/bin/${filler.repeat(118)}/`;
  const longNames = numbers(LONG_PATHS).map((index) => `${index}-`.padEnd(4096 - '/srv/bin/'.length, filler));
  // rpm limite un nom à 255 octets à l'installation, pas dans l'en-tête.
  const names = [...longNames, ...numbers(FILES - LONG_PATHS).map((index) => String(index).padStart(6, '0'))];
  return [
    { tag: 1116, type: TYPE.INT32, value: names.map((_, index) => (index < LONG_PATHS ? 0 : 1)) },
    { tag: 1117, type: TYPE.STRING_ARRAY, value: names },
    { tag: 1118, type: TYPE.STRING_ARRAY, value: ['/srv/bin/', shared] },
    { tag: 1030, type: TYPE.INT16, value: names.map((_, index) => (index % 2 === 0 ? MODE_FILE : MODE_DIRECTORY)) },
  ];
}

export function rpmAtLimits(filler: string): RpmSpec {
  const field = '&'.repeat(FIELD_BYTES);
  const changelogs = numbers(12);
  return {
    name: 'l'.repeat(255 - '-2.10-3.el9.noarch.rpm'.length),
    arch: 'noarch',
    tags: [
      ...KINDS.flatMap(relationTags),
      ...fileTags(filler),
      { tag: 1004, type: TYPE.I18N, value: [field] },
      { tag: 1005, type: TYPE.I18N, value: [field] },
      { tag: 1007, type: TYPE.STRING, value: field },
      { tag: 1011, type: TYPE.STRING, value: field },
      { tag: 1014, type: TYPE.STRING, value: field },
      { tag: 1015, type: TYPE.STRING, value: field },
      { tag: 1016, type: TYPE.I18N, value: [field] },
      { tag: 1020, type: TYPE.STRING, value: field },
      { tag: 1080, type: TYPE.INT32, value: changelogs.map((index) => 2000 - index) },
      { tag: 1081, type: TYPE.STRING_ARRAY, value: changelogs.map(() => field) },
      { tag: 1082, type: TYPE.STRING_ARRAY, value: changelogs.map(() => field) },
    ],
  };
}
