import type { ContentInventory } from '#domain/content-inventory.js';
import { LockmasterError } from '#domain/errors.js';
import type { IndexBudget, IndexCosts } from '#domain/index-budget.types.js';
import type { ParsedPackage } from '#domain/package.js';
import { APK_INDEX_CHECKSUM, buildApkIndexBlock, MAX_INDEX_RESOLUTION_COST } from '#formats/apk/index-builder.js';
import { parseDependency } from '#formats/apk/pkginfo.js';
import { claimedNames } from '#formats/apk/signing-input.js';
import { compareApkVersion } from '#formats/apk/version.js';
import { assertPublishedPath } from '#storage/paths.js';
import { isTooLongForPackage } from './cited-name.js';
import { assertSignedNames } from './signed-names.js';
import { relationNames, TargetCollector } from './target-collector.js';
import type { FormatRules, IndexedPackage, RelationTargets } from './types.js';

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
function collectInstallConditions(parsed: ParsedPackage, collector: TargetCollector): void {
  const installIf = parsed.control['install_if'] ?? '';
  if (installIf === '') return;
  const own = new Set([parsed.name, ...relationNames(parsed.provides)]);
  for (const token of collector.read(installIf.split(' '))) {
    const { conflict, relation } = parseDependency(token);
    collector.addCondition(relation.name, !conflict && isPackageName(relation.name) && !own.has(relation.name));
  }
}

/**
 * Une étiquette ou un chemin en conflit évince le paquet qui le fournit. Dans provides, abuild écrit des étiquettes
 * partout ; seul un chemin (`/bin/sh`, fourni par trois paquets d'Alpine 3.22) est signalé.
 */
function relationTargets(parsed: ParsedPackage): RelationTargets {
  const collector = new TargetCollector();
  for (const name of collector.read(relationNames(parsed.provides))) {
    if (isPackageName(name)) collector.addPatternBoundPackage(name);
    else if (name.startsWith('/')) collector.addUnattributed(name);
  }
  for (const name of collector.read(relationNames(parsed.conflicts))) {
    if (isPackageName(name)) collector.addPatternBoundPackage(name);
    else collector.addUnattributed(name);
  }
  for (const name of collector.read(relationNames(parsed.replaces))) {
    if (isPackageName(name)) collector.addOwnedPackage(name);
    else collector.addUnattributed(name);
  }
  collectInstallConditions(parsed, collector);
  return collector.targets();
}

/**
 * 16 noms sans dossier par index : au pire mesuré, 23 tronquent la base du client ; 16 laisse de la place à ses autres
 * dépôts.
 */
const INDEX_BUDGETS: readonly IndexBudget[] = [
  { kind: 'apk-resolution', limit: MAX_INDEX_RESOLUTION_COST, counting: 'sum' },
  { kind: 'apk-directoryless', limit: 16, counting: 'distinct-names' },
];

/** apk n'écrit aucune ligne `F:` : aucun dossier qu'il retienne, ou `size` nul ou absent, et il n'extrait rien. */
function isDirectoryless(parsed: IndexedPackage, inventory: ContentInventory | undefined): boolean {
  if (inventory?.writesDirectoryLine === undefined) {
    throw new LockmasterError('INDEX_COST_UNKNOWN', 'inventaire apk sans relevé des dossiers');
  }
  const extractsNothing = Number(parsed.control['size'] ?? '0') === 0;
  return extractsNothing || !inventory.writesDirectoryLine;
}

async function indexCosts(parsed: IndexedPackage, inventory: ContentInventory | undefined): Promise<IndexCosts> {
  const { name, version, arch, size, control, indexChecksum = '' } = parsed;
  const { resolutionCost } = buildApkIndexBlock({ name, version, arch, size, control, indexChecksum });
  return { 'apk-resolution': resolutionCost, 'apk-directoryless': isDirectoryless(parsed, inventory) ? 1 : 0 };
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
  indexBudgets: INDEX_BUDGETS,
  indexCosts,
  indexCostsNeedInventory: true,
  // Le paquet n'est pas signé (ADR-0017), mais le signataire contrôle chaque nom revendiqué dans l'APKINDEX :
  // un seul hors des motifs fait refuser l'index entier. `replaces` n'y est pas écrit : il relève de la revue.
  assertSignable(repo, { name, control }) {
    const claims = claimedNames(control['provides'] ?? '', '');
    assertSignedNames([name, ...claims], repo.allowedNames);
  },
};
