import type { ParsedPackage } from '#domain/package.js';
import { APK_INDEX_CHECKSUM } from '#formats/apk/index-builder.js';
import { parseApkDependencies } from '#formats/apk/pkginfo.js';
import { claimedNames } from '#formats/apk/signing-input.js';
import { compareApkVersion } from '#formats/apk/version.js';
import { assertPublishedPath } from '#storage/paths.js';
import { isTooLongForPackage } from './cited-name.js';
import { assertSignedNames } from './signed-names.js';
import type { FormatRules, JointConditions, RelationTargets } from './types.js';

// Règles APK (docs/03 §4).

/** Étiquette (`so:`, `cmd:`, `pc:`, `py3.12:`...) ou chemin (`/bin/sh`), jamais un nom de paquet. */
function isPackageName(name: string): boolean {
  return !isTooLongForPackage(name) && !name.includes(':') && !name.startsWith('/');
}

/**
 * apk installe le paquet sans qu'on le demande quand toutes les conditions d'install_if sont remplies (solver.c ;
 * constaté sur 2.14.4 et 2.14.12, test/e2e/publish/apk-install-if.test.ts). Une condition niée n'est jamais une
 * preuve : `!busybox=999` est remplie partout où busybox est installé. Le nom du paquet, ou un nom qu'il fournit, ne
 * dit rien des autres paquets installés.
 */
function installConditions(parsed: ParsedPackage, provided: readonly string[]): JointConditions {
  const installIf = parsed.control['install_if'] ?? '';
  const { depends, conflicts } = parseApkDependencies(installIf === '' ? [] : [installIf]);
  const required = depends.map((relation) => relation.name);
  const own = new Set([parsed.name, ...provided]);
  return {
    cited: [...required, ...conflicts.map((relation) => relation.name)],
    anchors: required.filter((name) => isPackageName(name) && !own.has(name)),
  };
}

/**
 * Une étiquette ou un chemin en conflit évince le paquet qui le fournit. Dans provides, abuild écrit des étiquettes
 * partout ; seul un chemin (`/bin/sh`, fourni par trois paquets d'Alpine 3.22) est signalé.
 */
function relationTargets(parsed: ParsedPackage): RelationTargets {
  const provided = parsed.provides.map((relation) => relation.name);
  const providedPaths = provided.filter((name) => name.startsWith('/'));
  const evicted = parsed.conflicts.map((relation) => relation.name);
  const replaced = parsed.replaces.map((relation) => relation.name);
  return {
    packages: [...provided, ...evicted, ...replaced].filter(isPackageName),
    mustBeOwned: replaced.filter(isPackageName),
    unattributed: [...providedPaths, ...[...evicted, ...replaced].filter((name) => !isPackageName(name))],
    jointConditions: installConditions(parsed, provided),
  };
}

export const apkRules: FormatRules = {
  format: 'apk',
  anyArch: 'noarch',
  publishedFile: (_repo, { name, version, arch }) => assertPublishedPath(`${arch}/${name}-${version}.apk`),
  compareVersions: compareApkVersion,
  epochOf: () => 0,
  relationTargets,
  // apk n'a pas d'équivalent : ce qui ne se retire pas est listé dans /etc/apk/world, relevé par la règle
  // `sensitive-content`.
  isEssential: () => false,
  isIndexable: ({ indexChecksum }) => indexChecksum !== undefined && APK_INDEX_CHECKSUM.test(indexChecksum),
  // Le paquet n'est pas signé (ADR-0017), mais le signataire contrôle chaque nom revendiqué dans l'APKINDEX :
  // un seul hors des motifs fait refuser l'index entier. `replaces` n'y est pas écrit : il relève de la revue.
  assertSignable(repo, { name, control }) {
    const claims = claimedNames(control['provides'] ?? '', '');
    assertSignedNames([name, ...claims], repo.allowedNames);
  },
};
