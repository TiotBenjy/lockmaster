import type { Db } from '../connection.js';
import { all, first, qb } from '../query.js';
import type { NameOwnership, PackageProvenance, PolicyInputPackage, VulnEnrichment } from './policy-inputs.types.js';

// Faits de la politique qui se lisent en base pour un paquet (docs/04 §3, SEC-02) : provenance, versions
// déjà approuvées, noms possédés par les autres dépôts, index amont. Aucune écriture.

/** PROVISOIRE : vulnEnrichment de repos/feeds.ts (branche des flux), même signature. */
export function vulnEnrichment(db: Db, cveIds: readonly string[]): Map<string, VulnEnrichment> {
  const kevState = first(db, qb.selectFrom('feed_state').select('fetched_at').where('name', '=', 'kev'));
  const kevLoaded = kevState !== undefined && kevState.fetched_at !== null;
  const unique = [...new Set(cveIds)];
  const enrichment = new Map<string, VulnEnrichment>();
  if (unique.length === 0) return enrichment;
  const kev = new Set(
    all(db, qb.selectFrom('kev').select('cve_id').where('cve_id', 'in', unique)).map((row) => row.cve_id),
  );
  const scores = new Map(
    all(db, qb.selectFrom('epss').selectAll().where('cve_id', 'in', unique)).map((row) => [row.cve_id, row] as const),
  );
  for (const cveId of unique) {
    const score = scores.get(cveId);
    enrichment.set(cveId, {
      inKev: kevLoaded ? kev.has(cveId) : null,
      epss: score?.score ?? null,
      epssPercentile: score?.percentile ?? null,
    });
  }
  return enrichment;
}

/** Origine et déposant tels qu'enregistrés à la réception (jamais complétés par une valeur par défaut). */
export function packageProvenance(db: Db, packageId: string): PackageProvenance | undefined {
  const query = qb.selectFrom('package_version').select(['origin', 'uploaded_by']).where('id', '=', packageId);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return { origin: row.origin, uploadedBy: row.uploaded_by };
}

/** Versions approuvées d'un nom et d'une architecture dans le dépôt, hors du paquet évalué. */
export function approvedVersions(db: Db, pkg: PolicyInputPackage): string[] {
  const query = qb
    .selectFrom('package_version')
    .select('version')
    .where('repo_id', '=', pkg.repoId)
    .where('name', '=', pkg.name)
    .where('arch', '=', pkg.arch)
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
  if (names.length === 0) return new Set();
  const query = qb
    .selectFrom('upstream_package')
    .innerJoin('upstream_source', 'upstream_source.id', 'upstream_package.source_id')
    .innerJoin('repository', 'repository.id', 'upstream_source.target_repo_id')
    .select('upstream_package.name')
    .distinct()
    .where('repository.distro', '=', distro)
    .where('upstream_package.name', 'in', [...names]);
  return new Set(all(db, query).map((row) => row.name));
}

function parseNames(text: string): string[] {
  const value: unknown = JSON.parse(text);
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}
