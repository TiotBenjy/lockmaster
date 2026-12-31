import type { Db } from '#db/connection.js';
import { listRepositories } from '#db/repos/repositories.js';
import { findWaiver, insertWaiver, listWaivers, revokeWaiver } from '#db/repos/waivers.js';
import type { WaiverRecord } from '#db/repos/waivers.types.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { WaiverActor, WaiverDeps, WaiverRequest, WaiverView } from './waivers.types.js';

// Exceptions motivées et datées sur une vulnérabilité (docs/04 §4, docs/05 waiver) : jamais éternelles
// (expiration obligatoire, au plus un an), jamais supprimées (révocation datée), chaque création et chaque
// révocation auditée dans la même transaction (invariant 9). Le moteur de politique ne lit que les
// exceptions actives (src/domain/policy.ts).

const DAY_MS = 24 * 3600 * 1000;
export const MAX_WAIVER_LIFETIME_MS = 365 * DAY_MS;
export const MIN_REASON_LENGTH = 20;
const MAX_REASON_LENGTH = 2000;
/** Famille en majuscules, tiret, identifiant ASCII : CVE-2024-1234, GHSA-xxxx-xxxx-xxxx, RHSA-2024:1234. */
const VULN_ID = /^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$/;
/** Noms de paquets deb, rpm et apk. */
const PACKAGE_NAME = /^[A-Za-z0-9][A-Za-z0-9+._~-]{0,127}$/;

function invalid(reason: string): LockmasterError {
  return new LockmasterError('WAIVER_INVALID', `exception invalide : ${reason}`);
}

export function isValidReason(reason: string): boolean {
  const length = reason.trim().length;
  return length >= MIN_REASON_LENGTH && length <= MAX_REASON_LENGTH;
}

/** Contrôles de docs/04 §4 ; lève WAIVER_INVALID sans recopier la valeur reçue. */
export function validateWaiver(request: WaiverRequest, now: number): void {
  if (!VULN_ID.test(request.vulnId)) throw invalid('identifiant de vulnérabilité');
  if (request.packageName !== null && !PACKAGE_NAME.test(request.packageName)) throw invalid('nom de paquet');
  if (!isValidReason(request.reason)) throw invalid(`justification de ${MIN_REASON_LENGTH} caractères au moins`);
  const isFuture = Number.isSafeInteger(request.expiresAt) && request.expiresAt > now;
  if (!isFuture) throw invalid('expiration absente ou passée');
  if (request.expiresAt > now + MAX_WAIVER_LIFETIME_MS) throw invalid('expiration au-delà d un an');
}

function repositoryIdOf(t: Tx, repoName: string | null): string | null {
  if (repoName === null) return null;
  const repo = listRepositories(t).find((candidate) => candidate.name === repoName);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
  return repo.id;
}

export function createWaiver(
  t: Tx,
  deps: WaiverDeps,
  request: WaiverRequest,
  author: WaiverActor,
  now: number,
): WaiverRecord {
  validateWaiver(request, now);
  const waiver = {
    id: deps.newId(),
    vulnId: request.vulnId,
    packageName: request.packageName,
    repoId: repositoryIdOf(t, request.repoName),
    reason: request.reason.trim(),
    createdBy: author.accountId,
    expiresAt: request.expiresAt,
  };
  insertWaiver(t, waiver);
  deps.recorder.record(t, {
    at: now,
    actor: author.actor,
    ip: author.ip,
    action: 'waiver.create',
    target: waiver.id,
    details: {
      vuln: waiver.vulnId,
      package: waiver.packageName,
      repo: request.repoName,
      expiresAt: waiver.expiresAt,
    },
  });
  return { ...waiver, revokedAt: null };
}

export function revokeWaiverById(t: Tx, deps: WaiverDeps, id: string, author: WaiverActor, now: number): void {
  const waiver = findWaiver(t, id);
  if (waiver === undefined) throw new LockmasterError('WAIVER_NOT_FOUND', 'exception inconnue');
  if (!revokeWaiver(t, id, now)) throw new LockmasterError('WAIVER_ALREADY_REVOKED', 'exception déjà révoquée');
  deps.recorder.record(t, {
    at: now,
    actor: author.actor,
    ip: author.ip,
    action: 'waiver.revoke',
    target: id,
    details: { vuln: waiver.vulnId, package: waiver.packageName, expiresAt: waiver.expiresAt },
  });
}

/** Nom du dépôt d'une exception (null : globale), ou undefined si elle n'existe pas. */
export function waiverRepository(db: Db, id: string): string | null | undefined {
  const waiver = findWaiver(db, id);
  if (waiver === undefined) return undefined;
  if (waiver.repoId === null) return null;
  return listRepositories(db).find((repo) => repo.id === waiver.repoId)?.name;
}

/** Exceptions visibles par l'appelant : `canSee` reçoit le nom du dépôt, ou null pour une exception globale. */
export function listWaiverViews(db: Db, now: number, canSee: (repoName: string | null) => boolean): WaiverView[] {
  const repoNames = new Map(listRepositories(db).map((repo) => [repo.id, repo.name]));
  const views: WaiverView[] = [];
  for (const waiver of listWaivers(db)) {
    let repo: string | null = null;
    if (waiver.repoId !== null) repo = repoNames.get(waiver.repoId) ?? null;
    if (waiver.repoId !== null && repo === null) continue;
    if (!canSee(repo)) continue;
    const active = waiver.revokedAt === null && now < waiver.expiresAt;
    const { id, vulnId, packageName, reason, createdBy, expiresAt, revokedAt } = waiver;
    views.push({ id, vulnId, packageName, repo, reason, createdBy, expiresAt, revokedAt, active });
  }
  return views;
}
