import type { Selectable } from 'kysely';
import { LockmasterError } from '#domain/errors.js';
import type { Db } from '../connection.js';
import { first, qb, run } from '../query.js';
import type { PackageResignatureTable } from '../schema.js';
import type { Tx } from '../tx.js';
import { serializePackageMetadata } from './package-metadata.js';
import { ensureArtifact, findPackageById, findPackageDescription } from './packages.js';
import type { CompletedResignature, ResignatureRecord, ResignatureRequest } from './resignature.types.js';

// Re-signature des RPM approuvés d'un dépôt en mode `resign` (docs/05 package_resignature, SEC-25). Les triggers de
// 0009_package_resignature tiennent les mêmes règles face à une écriture directe.

const notRequested = (): LockmasterError =>
  new LockmasterError('RESIGN_NOT_REQUESTED', 'aucune re-signature demandée pour ce paquet');

function toRecord(row: Selectable<PackageResignatureTable>): ResignatureRecord {
  return {
    packageId: row.package_id,
    original: row.original,
    candidate: row.candidate,
    resigned: row.resigned,
    keyFingerprint: row.key_fingerprint,
    requestedBy: row.requested_by,
    requestedAt: row.requested_at,
    completedAt: row.completed_at,
    lastError: row.last_error,
    failures: row.failures,
  };
}

/** Vrai si les paquets de ce dépôt n'entrent dans un canal que re-signés. */
export function repositoryResigns(db: Db, repoId: string): boolean {
  const row = first(db, qb.selectFrom('repository').select(['format', 'sign_mode']).where('id', '=', repoId));
  return row?.format === 'rpm' && row.sign_mode === 'resign';
}

export function findResignature(db: Db, packageId: string): ResignatureRecord | undefined {
  const row = first(db, qb.selectFrom('package_resignature').selectAll().where('package_id', '=', packageId));
  if (row === undefined) return undefined;
  return toRecord(row);
}

export function isResignaturePending({ requestedAt, completedAt }: ResignatureRecord): boolean {
  return completedAt === null || requestedAt > completedAt;
}

/**
 * Demande la re-signature d'un paquet. Une nouvelle demande repart du même original ; l'artefact déjà signé reste
 * celui du paquet jusqu'au suivant.
 */
export function requestResignature(t: Tx, request: ResignatureRequest): void {
  const { packageId, requestedBy, now } = request;
  const previous = findResignature(t, packageId);
  if (previous !== undefined) {
    // Toujours après l'achèvement précédent, même si l'horloge a reculé : sinon la demande passerait pour traitée.
    const requestedAt = Math.max(now, (previous.completedAt ?? 0) + 1);
    const pending = { requested_by: requestedBy, requested_at: requestedAt, last_error: null, failures: 0 };
    run(t, qb.updateTable('package_resignature').set(pending).where('package_id', '=', packageId));
    return;
  }
  const pkg = findPackageById(t, packageId);
  if (pkg === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const row = { package_id: pkg.id, original: pkg.artifact, requested_by: requestedBy, requested_at: now };
  run(t, qb.insertInto('package_resignature').values(row));
}

/** Note le blob écrit par l'essai en cours (ou aucun), pour que l'essai suivant sache le supprimer. */
export function setResignatureCandidate(t: Tx, packageId: string, sha256: string | null): void {
  run(t, qb.updateTable('package_resignature').set({ candidate: sha256 }).where('package_id', '=', packageId));
}

/** Enregistre le code du dernier échec ; rend le nombre d'échecs de suite avec ce code. */
export function setResignatureError(t: Tx, packageId: string, code: string): number {
  const previous = findResignature(t, packageId);
  if (previous === undefined) throw notRequested();
  const failures = previous.lastError === code ? previous.failures + 1 : 1;
  const failure = { last_error: code, failures };
  run(t, qb.updateTable('package_resignature').set(failure).where('package_id', '=', packageId));
  return failures;
}

/** Données d'index approuvées, sauf celles que fixe le nouvel en-tête de signature. */
function resignedMetadata(t: Tx, { packageId, index: changed }: CompletedResignature): string {
  const approved = findPackageDescription(t, packageId);
  if (approved?.index === undefined) throw notRequested();
  return serializePackageMetadata({ control: approved.control, index: { ...approved.index, ...changed } });
}

/** L'artefact re-signé devient le contenu du paquet. `updated_at` ne change pas : l'approbation reste la même. */
export function completeResignature(t: Tx, completed: CompletedResignature): void {
  const { packageId, original, artifact, keyFingerprint, now } = completed;
  const request = findResignature(t, packageId);
  if (request?.original !== original) throw notRequested();
  const resigned = artifact.digests.sha256;
  ensureArtifact(t, { ...artifact, format: 'rpm' }, now, original);
  const done = {
    resigned,
    key_fingerprint: keyFingerprint,
    completed_at: Math.max(now, request.requestedAt),
    candidate: null,
    last_error: null,
    failures: 0,
  };
  run(t, qb.updateTable('package_resignature').set(done).where('package_id', '=', packageId));
  const content = { artifact: resigned, metadata: resignedMetadata(t, completed) };
  run(t, qb.updateTable('package_version').set(content).where('id', '=', packageId));
}
