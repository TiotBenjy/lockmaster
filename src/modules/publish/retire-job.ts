import { z } from 'zod';
import { enqueueJob } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { deleteTargetFile } from '#db/repos/publication.js';
import { artifactPublications } from '#db/repos/retirement.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { assertPublishedPath } from '#storage/paths.js';
import { channelLockKey, targetLockKey } from './locks.js';
import { errorCode, errorKind } from './push.js';
import type { RetireCleanupResult } from './retire.types.js';
import type { PublishTarget } from './targets/types.js';
import type { PublishDeps } from './types.js';

// Suppression immédiate du fichier d'un paquet retiré sur toutes les cibles (docs/04 §5, ADR-0003), par le
// job persistant `publish.retire` : idempotent (un chemin absent est ignoré), rejoué par la file tant
// qu'une cible échoue. L'état du paquet a déjà changé dans la transaction du retrait : aucune génération
// nouvelle ne le contient plus. Avant de supprimer, le job attend la fin de toute publication en cours de
// chaque canal concerné (verrou du canal, ADR-0003) : une génération construite avant le retrait ne peut
// plus renvoyer le fichier après sa suppression. Puis, cible par cible sous son verrou, suppression et
// oubli du fichier (`target_file`) avec audit. Un échec est audité, journalisé et fait échouer le job.

export const RETIRE_JOB_KIND = 'publish.retire';

const retirePayload = z.strictObject({ package: z.string().min(1).max(64) });

/** Un fichier de paquet publié, jamais un dossier : `remove` d'une cible supprime récursivement. */
const PACKAGE_FILE = /\.(deb|rpm|apk)$/;

/** Met en file la suppression des fichiers d'un paquet retiré ; une seule attend à la fois par paquet. */
export function enqueueRetireCleanup(t: Tx, request: { id: string; packageId: string; now: number }): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: RETIRE_JOB_KIND,
    payload: { package: request.packageId },
    dedupeKey: `retire:${request.packageId}`,
    runAfter: request.now,
    createdBy: null,
  });
}

/** Chemins publiés du contenu du paquet, revalidés (invariant 4) avant toute suppression. */
function retiredPaths(publications: readonly { path: string }[]): string[] {
  const paths = [...new Set(publications.map((publication) => publication.path))].sort();
  for (const path of paths) {
    assertPublishedPath(path);
    if (!PACKAGE_FILE.test(path)) {
      throw new LockmasterError('RETIRE_PATH_REFUSED', 'chemin enregistré qui n est pas un fichier de paquet');
    }
  }
  return paths;
}

function recordRemoval(deps: PublishDeps, target: PublishTarget, packageId: string, paths: readonly string[]): void {
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    for (const path of paths) deleteTargetFile(t, target.name, path);
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.target.retire',
      target: packageId,
      details: { target: target.name, paths: paths.length },
    });
  });
}

function recordFailure(deps: PublishDeps, target: PublishTarget, packageId: string, error: unknown): void {
  const code = errorCode(error, 'TARGET_UNAVAILABLE');
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.retire.failed',
      target: packageId,
      details: { target: target.name, package: packageId, code },
    });
  });
  deps.logger.error({
    event: 'publish.retire.target_failed',
    target: target.name,
    package: packageId,
    code,
    ...errorKind(error),
  });
}

/** Vrai si le paquet est redevenu publiable (approuvé après revue) : son fichier ne doit plus être supprimé. */
function isPublishableAgain(deps: PublishDeps, packageId: string): boolean {
  return findPackageById(deps.db, packageId)?.state === 'approved';
}

/**
 * Supprime de chaque cible les fichiers publiés d'un paquet retiré. Rend les chemins et les cibles traités ;
 * lève RETIRE_TARGET_FAILED si une cible a échoué (les autres sont traitées quand même).
 */
export async function removeRetiredFiles(deps: PublishDeps, packageId: string): Promise<RetireCleanupResult> {
  const record = findPackageById(deps.db, packageId);
  if (record === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  if (record.state === 'approved') return { paths: [], targets: [] };
  const publications = artifactPublications(deps.db, record.repoId, record.artifact);
  const paths = retiredPaths(publications);
  if (paths.length === 0) return { paths, targets: [] };

  // Barrière : toute publication en cours de ces canaux se termine avant la suppression.
  for (const channelId of new Set(publications.map((publication) => publication.channelId))) {
    await deps.locks.run(channelLockKey(channelId), async () => undefined);
  }

  const done: string[] = [];
  const failed: string[] = [];
  for (const target of deps.targets) {
    await deps.locks.run(targetLockKey(target.name), async () => {
      if (isPublishableAgain(deps, packageId)) return;
      try {
        await target.remove(paths);
      } catch (error) {
        recordFailure(deps, target, packageId, error);
        failed.push(target.name);
        return;
      }
      recordRemoval(deps, target, packageId, paths);
      done.push(target.name);
    });
  }
  if (failed.length > 0) {
    throw new LockmasterError('RETIRE_TARGET_FAILED', `retrait incomplet sur les cibles : ${failed.join(', ')}`);
  }
  if (done.length === 0) return { paths: [], targets: [] };
  deps.logger.info({ event: 'publish.retire.done', package: packageId, targets: done.length, paths: paths.length });
  return { paths, targets: done };
}

/** Job `publish.retire` : rejoué par la file (délai croissant) tant qu'une cible échoue. */
export function retireJobHandler(deps: PublishDeps): JobHandler {
  return async (job) => {
    const payload = retirePayload.parse(job.payload);
    await removeRetiredFiles(deps, payload.package);
  };
}
