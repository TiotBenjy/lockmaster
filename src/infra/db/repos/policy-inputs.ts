import { batches } from '../batches.js';
import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { NameOwnership, PackageProvenance, PolicyInputPackage } from './policy-inputs.types.js';

// Faits de la politique qui se lisent en base pour un paquet (docs/04 §3, SEC-02) : provenance, versions
// déjà approuvées, noms possédés par les autres dépôts, index amont. Aucune écriture.

/** Noms par requête IN. */
const LOOKUP_BATCH = 500;

/** Origine et déposant tels qu'enregistrés à la réception (jamais complétés par une valeur par défaut). */
export function packageProvenance(db: Db, packageId: string): PackageProvenance | undefined {
  const query = qb.selectFrom('package_version').select(['origin', 'uploaded_by']).where('id', '=', packageId);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return { origin: row.origin, uploadedBy: row.uploaded_by };
}

/** Versions approuvées d'un nom dans le dépôt, toute architecture confondue, hors du paquet évalué. */
export function approvedVersions(db: Db, pkg: PolicyInputPackage): string[] {
  const query = qb
    .selectFrom('package_version')
    .select('version')
    .where('repo_id', '=', pkg.repoId)
    .where('name', '=', pkg.name)
    .where('state', '=', 'approved')
    .where('id', '!=', pkg.id);
  return all(db, query).map((row) => row.version);
}

/** Vrai si une version de ce nom, toute architecture confondue, a déjà été approuvée dans le dépôt. */
export function nameKnownInRepository(db: Db, pkg: PolicyInputPackage): boolean {
  const query = qb
    .selectFrom('package_version')
    .select('id')
    .where('repo_id', '=', pkg.repoId)
    .where('name', '=', pkg.name)
    .where('state', '=', 'approved')
    .where('id', '!=', pkg.id)
    .limit(1);
  return first(db, query) !== undefined;
}

/** Noms dont le dépôt a déjà approuvé une version, parmi ceux donnés. */
export function approvedNamesAmong(db: Db, repoId: string, names: readonly string[]): Set<string> {
  const approved = new Set<string>();
  for (const batch of batches(names, LOOKUP_BATCH)) {
    const query = qb
      .selectFrom('package_version')
      .select('name')
      .distinct()
      .where('repo_id', '=', repoId)
      .where('name', 'in', batch)
      .where('state', '=', 'approved');
    for (const row of all(db, query)) approved.add(row.name);
  }
  return approved;
}

/** Motifs de noms et noms de paquets des autres dépôts (ce qu'ils possèdent, SEC-02). */
export function otherRepositoriesOwnership(db: Db, repoId: string): NameOwnership {
  const repos = all(db, qb.selectFrom('repository').select('allowed_names').where('id', '!=', repoId));
  const patterns = repos.flatMap((row) => parseNames(row.allowed_names));
  const names = all(
    db,
    qb
      .selectFrom('package_version')
      .select('name')
      .distinct()
      .where('repo_id', '!=', repoId)
      .where('state', '!=', 'deleted'),
  ).map((row) => row.name);
  return { patterns, names: new Set(names) };
}

/** Versions amont indexées pour ce nom, sur les sources dont le dépôt cible a la même distribution. */
export function upstreamVersions(db: Db, distro: string, name: string): string[] {
  const query = qb
    .selectFrom('upstream_package')
    .innerJoin('upstream_source', 'upstream_source.id', 'upstream_package.source_id')
    .innerJoin('repository', 'repository.id', 'upstream_source.target_repo_id')
    .select('upstream_package.version')
    .where('repository.distro', '=', distro)
    .where('upstream_package.name', '=', name);
  return all(db, query).map((row) => row.version);
}

/** Noms indexés en amont pour la distribution, parmi ceux donnés (noms protégés, SEC-02). */
export function upstreamNamesAmong(db: Db, distro: string, names: readonly string[]): Set<string> {
  const indexed = new Set<string>();
  for (const batch of batches(names, LOOKUP_BATCH)) {
    const query = qb
      .selectFrom('upstream_package')
      .innerJoin('upstream_source', 'upstream_source.id', 'upstream_package.source_id')
      .innerJoin('repository', 'repository.id', 'upstream_source.target_repo_id')
      .select('upstream_package.name')
      .distinct()
      .where('repository.distro', '=', distro)
      .where('upstream_package.name', 'in', batch);
    for (const row of all(db, query)) indexed.add(row.name);
  }
  return indexed;
}

function parseNames(text: string): string[] {
  const value: unknown = JSON.parse(text);
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}
