import type { ParsedPackage } from '#domain/package.js';
import { parseApkDependencies } from '#formats/apk/pkginfo.js';
import { claimedNames } from '#formats/apk/signing-input.js';
import { compareApkVersion } from '#formats/apk/version.js';
import { assertPublishedPath } from '#storage/paths.js';
import { isTooLongForPackage } from './cited-name.js';
import { assertSignedNames } from './signed-names.js';
import type { FormatRules, RelationTargets } from './types.js';

// Règles APK (docs/03 §4).

/** Identifiant `C:` : `Q1`, puis le SHA-1 du membre contrôle en base64. */
const INDEX_CHECKSUM = /^Q1[A-Za-z0-9+/]{27}=$/;

/** Étiquette (`so:`, `cmd:`, `pc:`, `py3.12:`...) ou chemin (`/bin/sh`), jamais un nom de paquet. */
function isPackageName(name: string): boolean {
  return !isTooLongForPackage(name) && !name.includes(':') && !name.startsWith('/');
}

/** Conditions d'install_if, négations comprises : réunies, elles font installer le paquet sans qu'on le demande. */
function installConditions(parsed: ParsedPackage): string[] {
  const installIf = parsed.control['install_if'] ?? '';
  if (installIf === '') return [];
  const { depends, conflicts } = parseApkDependencies([installIf]);
  return [...depends, ...conflicts].map((relation) => relation.name);
}

/** Une étiquette ou un chemin en conflit évince le paquet qui le fournit ; dans provides, abuild en écrit partout. */
function relationTargets(parsed: ParsedPackage): RelationTargets {
  const provided = parsed.provides.map((relation) => relation.name);
  const evicted = parsed.conflicts.map((relation) => relation.name);
  const replaced = parsed.replaces.map((relation) => relation.name);
  const mustBeOwned = [...replaced, ...installConditions(parsed)];
  return {
    packages: [...provided, ...evicted, ...mustBeOwned].filter(isPackageName),
    mustBeOwned: mustBeOwned.filter(isPackageName),
    unattributed: [...evicted, ...mustBeOwned].filter((name) => !isPackageName(name)),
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
  isIndexable: ({ indexChecksum }) => indexChecksum !== undefined && INDEX_CHECKSUM.test(indexChecksum),
  // Le paquet n'est pas signé (ADR-0017), mais le signataire contrôle chaque nom revendiqué dans l'APKINDEX :
  // un seul hors des motifs fait refuser l'index entier. `replaces` n'y est pas écrit : il relève de la revue.
  assertSignable(repo, { name, control }) {
    const claims = claimedNames(control['provides'] ?? '', '');
    assertSignedNames([name, ...claims], repo.allowedNames);
  },
};
