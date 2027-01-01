// Dépendances écrites dans primary.xml : les filtres de createrepo_c (cr_package_from_header,
// src/parsehdr.c), sauf celui de libc.so.6, qui ne garde que le symbole de version le plus haut et perd les
// dépendances sans numéro comme `libc.so.6(GLIBC_ABI_DT_RELR)` (docs/03 §3.3).

import type { RpmIndex, RpmIndexRelation } from '#domain/package-index.types.js';
import { isPrimaryFile } from './primary-file.js';

/** Nom, opérateur et version : deux relations de même clé demandent la même chose. */
function relationKey(relation: RpmIndexRelation): string {
  return JSON.stringify([relation.name, relation.operator, relation.epoch, relation.version, relation.release]);
}

/** Fichiers primaires que le paquet installe et demande : peu, alors qu'il peut installer 500 000 fichiers. */
function ownRequiredFiles(requires: readonly RpmIndexRelation[], files: readonly string[]): Set<string> {
  const required = new Set(requires.map(({ name }) => name).filter(isPrimaryFile));
  if (required.size === 0) return required;
  return new Set(files.filter((path) => required.has(path)));
}

/**
 * Retire : `rpmlib(...)`, fonctions de rpm lui-même, que dnf chercherait en vain dans les dépôts ; un fichier
 * que le paquet installe et que primary.xml liste ; ce que le paquet fournit à l'identique ; une répétition
 * de la dernière dépendance du même nom.
 */
export function publishedRequires(relations: RpmIndex['relations'], files: readonly string[]): RpmIndexRelation[] {
  const ownFiles = ownRequiredFiles(relations.requires, files);
  const provided = new Set(relations.provides.map(relationKey));
  const lastByName = new Map<string, string>();
  return relations.requires.filter((relation) => {
    if (relation.name.startsWith('rpmlib(')) return false;
    if (ownFiles.has(relation.name)) return false;
    const key = relationKey(relation);
    if (provided.has(key)) return false;
    const identity = `${key} ${relation.pre === true}`;
    if (lastByName.get(relation.name) === identity) return false;
    lastByName.set(relation.name, identity);
    return true;
  });
}
