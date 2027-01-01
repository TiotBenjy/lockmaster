import type { Selectable } from 'kysely';
import { LockmasterError } from '#domain/errors.js';
import type { Db } from '../connection.js';
import { first, qb, run } from '../query.js';
import type { PackageResignatureTable } from '../schema.js';
import type { Tx } from '../tx.js';
import { serializePackageMetadata } from './package-metadata.js';
import { ensureArtifact, findPackageById } from './packages.js';
import type { CompletedResignature, ResignatureRecord, ResignatureRequest } from './resignature.types.js';

// Re-signature des RPM approuvés d'un dépôt en mode `resign` (docs/05 package_resignature, SEC-25). Les triggers de
// 0009_package_resignature tiennent les mêmes règles face à une écriture directe.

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

/** Demande la re-signature d'un paquet ; une demande précédente, même achevée, repart de l'original. */
export function requestResignature(t: Tx, request: ResignatureRequest): void {
  const pending = {
    requested_by: request.requestedBy,
    requested_at: request.now,
    resigned: null,
    key_fingerprint: null,
    completed_at: null,
    last_error: null,
  };
  const reset = qb.updateTable('package_resignature').set(pending).where('package_id', '=', request.packageId);
  if (run(t, reset).changes === 1) return;
  const pkg = findPackageById(t, request.packageId);
  if (pkg === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const row = { package_id: pkg.id, original: pkg.artifact, candidate: null, ...pending };
  run(t, qb.insertInto('package_resignature').values(row));
}

/** Note le blob écrit par l'essai en cours (ou aucun), pour que l'essai suivant sache le supprimer. */
export function setResignatureCandidate(t: Tx, packageId: string, sha256: string | null): void {
  run(t, qb.updateTable('package_resignature').set({ candidate: sha256 }).where('package_id', '=', packageId));
}

/** Enregistre le code du dernier échec ; rend faux s'il était déjà celui-là. */
export function setResignatureError(t: Tx, packageId: string, code: string): boolean {
  const query = qb
    .updateTable('package_resignature')
    .set({ last_error: code })
    .where('package_id', '=', packageId)
    .where('last_error', 'is not', code);
  return run(t, query).changes === 1;
}

/** L'artefact re-signé devient le contenu du paquet. `updated_at` ne change pas : l'approbation reste la même. */
export function completeResignature(t: Tx, completed: CompletedResignature): void {
  const { packageId, original, parsed, now } = completed;
  const resigned = parsed.digests.sha256;
  ensureArtifact(t, parsed, now, original);
  const done = {
    resigned,
    key_fingerprint: completed.keyFingerprint,
    completed_at: now,
    candidate: null,
    last_error: null,
  };
  const record = qb
    .updateTable('package_resignature')
    .set(done)
    .where('package_id', '=', packageId)
    .where('original', '=', original);
  const content = {
    artifact: resigned,
    metadata: serializePackageMetadata(parsed),
    files: JSON.stringify(parsed.files ?? []),
  };
  const replace = qb.updateTable('package_version').set(content).where('id', '=', packageId);
  if (run(t, record).changes !== 1 || run(t, replace).changes !== 1) {
    throw new LockmasterError('RESIGN_NOT_REQUESTED', 'aucune re-signature demandée pour ce paquet');
  }
}
