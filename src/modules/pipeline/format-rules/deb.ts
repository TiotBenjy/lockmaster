import { controlValue, declaresEssential } from '#domain/control-fields.js';
import { LockmasterError } from '#domain/errors.js';
import type { ParsedPackage } from '#domain/package.js';
import { compareDebVersion, parseDebVersion } from '#formats/deb/version.js';
import { debPoolPath } from '#storage/paths.js';
import { relationNames, TargetCollector } from './target-collector.js';
import type { FormatRules, RelationTargets } from './types.js';

// Règles Debian (docs/03 §2).

/** Noms d'un champ de relations brut : `a (>= 1), b:amd64 | c` donne a, b et c. */
function rawRelationNames(field: string | undefined): string[] {
  if (field === undefined) return [];
  return field
    .split(/[,|]/)
    .map((part) => part.trim().split(/[\s(:[]/)[0] ?? '')
    .filter((name) => name !== '');
}

/**
 * Relations qui peuvent remplacer ou évincer un autre paquet. Breaks est relu brut. Un nom fourni n'est pas soumis
 * aux motifs : 14,8 % des paquets de Debian 12 en fournissent un étranger à leur source (docs/04 §3).
 */
function relationTargets(parsed: ParsedPackage): RelationTargets {
  const collector = new TargetCollector();
  for (const name of collector.read(relationNames(parsed.provides))) collector.addPackage(name);
  const broken = rawRelationNames(controlValue(parsed.control, 'Breaks'));
  for (const evicted of [relationNames(parsed.conflicts), relationNames(parsed.replaces), broken]) {
    for (const name of collector.read(evicted)) collector.addPatternBoundPackage(name);
  }
  return collector.targets();
}

export const debRules: FormatRules = {
  format: 'deb',
  anyArch: 'all',
  // L'epoch n'entre pas dans le nom de fichier (docs/03 §2.2) : `1:1.0` et `1.0` auraient le même chemin `pool/`.
  publishedFile(repo, { name, version, arch, source }) {
    const component = repo.components[0];
    if (component === undefined) throw new LockmasterError('REPO_INVALID', 'dépôt sans composant');
    return debPoolPath({ component, source, name, version, arch });
  },
  compareVersions: compareDebVersion,
  epochOf: (version) => parseDebVersion(version).epoch,
  relationTargets,
  isEssential: (parsed) => declaresEssential(parsed.control),
  // L'index se construit depuis les champs de contrôle, toujours présents.
  isIndexable: () => true,
  indexBudgets: [],
  indexCosts: async () => ({}),
  indexCostsNeedInventory: false,
  // Seul le fichier Release est signé : le signataire n'y voit aucun nom de paquet.
  assertSignable: null,
};
