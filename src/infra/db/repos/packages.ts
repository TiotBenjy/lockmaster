import type { Selectable } from 'kysely';
import type { ParsedPackage } from '#domain/package.js';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { PackageVersionTable } from '../schema.js';
import type { Tx } from '../tx.js';
import { readPackageMetadata, serializePackageMetadata } from './package-metadata.js';
import type {
  NewPackage,
  PackageDescription,
  PackageIdentity,
  PackageRecord,
  PackageStateChange,
  PackageVariant,
} from './packages.types.js';

// Paquets reçus. L'identité d'un paquet est (dépôt, nom, version, architecture) lue dans son contenu
// (S10) ; un même contenu (sha256) ne crée qu'un artefact.

/**
 * Ajoute l'artefact s'il n'existe pas encore : un contenu identique garde sa ligne. `derivedFrom` : original d'un
 * artefact re-signé.
 */
export function ensureArtifact(
  t: Tx,
  parsed: Pick<ParsedPackage, 'format' | 'size' | 'digests'>,
  now: number,
  derivedFrom: string | null = null,
): void {
  const row = {
    sha256: parsed.digests.sha256,
    sha512: parsed.digests.sha512,
    sha1: parsed.digests.sha1,
    md5: parsed.digests.md5,
    size: parsed.size,
    format: parsed.format,
    created_at: now,
    derived_from: derivedFrom,
  };
  run(
    t,
    qb
      .insertInto('artifact')
      .values(row)
      .onConflict((conflict) => conflict.column('sha256').doNothing()),
  );
  if (derivedFrom === null) return;
  // Contenu déjà connu sans origine (reçu tel quel) : le lien que suit un retrait manquerait.
  const unlinked = qb
    .updateTable('artifact')
    .set({ derived_from: derivedFrom })
    .where('sha256', '=', row.sha256)
    .where('derived_from', 'is', null);
  run(t, unlinked);
}

export function insertPackage(t: Tx, input: NewPackage): void {
  const { parsed } = input;
  ensureArtifact(t, parsed, input.now);
  let files: string | null = null;
  if (parsed.files !== undefined) files = JSON.stringify(parsed.files);
  const row = {
    id: input.id,
    repo_id: input.repoId,
    artifact: parsed.digests.sha256,
    name: parsed.name,
    version: parsed.version,
    arch: parsed.arch,
    source_name: parsed.sourceName ?? null,
    source_version: parsed.sourceVersion ?? null,
    metadata: serializePackageMetadata(parsed),
    files,
    state: input.state,
    origin: 'upload' as const,
    upstream_source_id: null,
    uploaded_by: input.uploadedBy,
    created_at: input.now,
    updated_at: input.now,
  };
  run(t, qb.insertInto('package_version').values(row));
}

function toRecord(row: Selectable<PackageVersionTable>): PackageRecord {
  return {
    id: row.id,
    repoId: row.repo_id,
    artifact: row.artifact,
    name: row.name,
    version: row.version,
    arch: row.arch,
    state: row.state,
    uploadedBy: row.uploaded_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    rejection: row.rejection,
    validationStartedAt: row.validation_started_at,
  };
}

export function findPackageById(db: Db, id: string): PackageRecord | undefined {
  const row = first(db, qb.selectFrom('package_version').selectAll().where('id', '=', id));
  if (row === undefined) return undefined;
  return toRecord(row);
}

/** Identité et métadonnées d'un paquet, telles que lues à sa réception. */
export function findPackageDescription(db: Db, id: string): PackageDescription | undefined {
  const columns = ['name', 'version', 'arch', 'metadata', 'files'] as const;
  const row = first(db, qb.selectFrom('package_version').select(columns).where('id', '=', id));
  if (row === undefined) return undefined;
  return { name: row.name, version: row.version, arch: row.arch, ...readPackageMetadata(row) };
}

/**
 * Change l'état seulement s'il vaut encore `from` ; rend faux sinon (transition concurrente). La cause du
 * rejet et le début de validation sont écrits tels quels (triggers de 0003_package_state).
 */
export function updatePackageState(t: Tx, change: PackageStateChange): boolean {
  const query = qb
    .updateTable('package_version')
    .set({
      state: change.to,
      updated_at: change.now,
      rejection: change.rejection,
      validation_started_at: change.validationStartedAt,
    })
    .where('id', '=', change.id)
    .where('state', '=', change.from);
  return run(t, query).changes === 1;
}

export function findPackageByIdentity(db: Db, identity: PackageIdentity): PackageRecord | undefined {
  const query = qb
    .selectFrom('package_version')
    .selectAll()
    .where('repo_id', '=', identity.repoId)
    .where('name', '=', identity.name)
    .where('version', '=', identity.version)
    .where('arch', '=', identity.arch);
  const row = first(db, query);
  if (row === undefined) return undefined;
  return toRecord(row);
}

/** Vrai si une ligne `artifact` référence ce contenu (un paquet l'a enregistré). */
export function artifactExists(db: Db, sha256: string): boolean {
  return first(db, qb.selectFrom('artifact').select('sha256').where('sha256', '=', sha256)) !== undefined;
}

/** Taille et empreintes d'un contenu, ou undefined s'il n'est pas enregistré. */
export function findArtifact(db: Db, sha256: string): Pick<ParsedPackage, 'size' | 'digests'> | undefined {
  const row = first(db, qb.selectFrom('artifact').selectAll().where('sha256', '=', sha256));
  if (row === undefined) return undefined;
  const { sha512, sha1, md5, size } = row;
  return { size, digests: { sha256, sha512, sha1, md5 } };
}

/** Taille enregistrée d'un contenu, ou undefined s'il n'est pas enregistré. */
export function artifactSize(db: Db, sha256: string): number | undefined {
  return first(db, qb.selectFrom('artifact').select('size').where('sha256', '=', sha256))?.size;
}

/**
 * Versions d'un nom et d'une architecture dans un dépôt, supprimées comprises : le fichier d'une version
 * supprimée peut rester sur une cible, qui refuserait d'écraser son chemin `pool/`.
 */
export function listPackageVariants(db: Db, repoId: string, name: string, arch: string): PackageVariant[] {
  const query = qb
    .selectFrom('package_version')
    .select(['id', 'version', 'artifact', 'source_name'])
    .where('repo_id', '=', repoId)
    .where('name', '=', name)
    .where('arch', '=', arch);
  return all(db, query).map((row) => ({
    id: row.id,
    version: row.version,
    artifact: row.artifact,
    sourceName: row.source_name,
  }));
}

export function addChannelEntry(t: Tx, channelId: string, packageId: string, by: string | null, now: number): void {
  const row = { channel_id: channelId, package_id: packageId, added_at: now, added_by: by };
  run(
    t,
    qb
      .insertInto('channel_entry')
      .values(row)
      .onConflict((conflict) => conflict.columns(['channel_id', 'package_id']).doNothing()),
  );
}

export function removeChannelEntry(t: Tx, channelId: string, packageId: string): void {
  run(t, qb.deleteFrom('channel_entry').where('channel_id', '=', channelId).where('package_id', '=', packageId));
}
