import { z } from 'zod';
import { enqueueJob } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { deleteTargetFile, setGenerationState } from '#db/repos/publication.js';
import { listChannels } from '#db/repos/repositories.js';
import { artifactFamily, artifactPublications, targetFileArtifacts } from '#db/repos/retirement.js';
import type { ArtifactPublication } from '#db/repos/retirement.types.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { enqueuePublish, hastenPublish } from './job.js';
import { channelLockKey, targetLockKey } from './locks.js';
import { publisherFor } from './publishers.js';
import { removeUnservedStaging } from './purged-staging.js';
import { errorCode, errorKind } from './push.js';
import type { RetireCleanupResult } from './retire.types.js';
import type { PublishTarget } from './targets/types.js';
import type { PublishDeps } from './types.js';

// Suppression immédiate du fichier d'un paquet retiré sur toutes les cibles (docs/04 §5, ADR-0003), par le
// job persistant `publish.retire` : idempotent (un chemin absent est ignoré), rejoué sans limite par la file
// tant qu'une cible échoue (chaque échec est audité et journalisé). L'état du paquet a déjà changé dans la
// transaction du retrait. Le job attend d'abord la fin de toute publication en cours des canaux du dépôt
// (verrou de canal) ; il relit alors les générations qui publient le contenu, purge (avec audit) celles
// qu'une publication en vol aurait enregistrées, supprime leur staging, puis, cible par cible sous son
// verrou, supprime les fichiers et les oublie (`target_file`). Seuls sont supprimés des chemins que
// `generation_entry` associe au contenu dans les canaux du dépôt du paquet, revalidés par le publieur du
// format ; jamais un chemin que la cible a reçu depuis pour un autre contenu (job rejoué).

export const RETIRE_JOB_KIND = 'publish.retire';

const retirePayload = z.strictObject({ package: z.string().min(1).max(64) });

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

/**
 * Chemins publiés du contenu (un même contenu peut en avoir plusieurs : un par canal et par architecture
 * selon le format), revalidés par le publieur du format avant toute suppression (invariant 4) : fichier de
 * paquet de son dépôt, jamais un dossier (`remove` est récursif).
 */
function retiredPaths(deps: PublishDeps, publications: readonly ArtifactPublication[]): string[] {
  const paths = new Set<string>();
  for (const publication of publications) {
    const publisher = publisherFor(deps.publishers, publication.repoFormat);
    paths.add(publisher.assertPackagePath(publication.repoName, publication.path));
  }
  return [...paths].sort();
}

/** Barrière : toute publication en cours d'un canal du dépôt se termine avant la suite. */
async function waitForChannelWriters(deps: PublishDeps, repoId: string): Promise<void> {
  for (const channel of listChannels(deps.db, repoId)) {
    await deps.locks.run(channelLockKey(channel.id), async () => undefined);
  }
}

/**
 * Purge, avec audit, les générations non purgées qui publient encore le contenu : une publication en vol
 * pendant le retrait a pu en enregistrer une. Leur canal est republié.
 */
function purgeLateGenerations(
  deps: PublishDeps,
  newId: () => string,
  packageId: string,
  publications: readonly ArtifactPublication[],
): void {
  const late = new Map<string, ArtifactPublication>();
  for (const publication of publications) {
    if (publication.generationState === 'purged') continue;
    late.set(`${publication.channelId}:${publication.number}`, publication);
  }
  if (late.size === 0) return;
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    const republished = new Set<string>();
    for (const generation of late.values()) {
      setGenerationState(t, generation.channelId, generation.number, 'purged');
      deps.recorder.record(t, {
        at,
        actor: deps.actor,
        ip: null,
        action: 'publish.generation.purge',
        target: `${generation.repoName}/${generation.channelName}`,
        details: { number: generation.number, package: packageId, reason: 'retire' },
      });
      if (republished.has(generation.channelId)) continue;
      republished.add(generation.channelId);
      const request = { id: newId(), repo: generation.repoName, channel: generation.channelName, now: at };
      enqueuePublish(t, { ...request, createdBy: null });
    }
  });
}

/**
 * Une publication interrompue pendant que le retrait était demandé a transmis son délai à celle qu'il a mise en file
 * (resumeInterruptedJob) : il est borné ici, avant les cibles, dont l'une peut être en panne.
 */
function hastenRepublication(deps: PublishDeps, publications: readonly ArtifactPublication[]): void {
  const now = deps.clock.now().getTime();
  deps.transaction((t) => {
    for (const { repoName, channelName } of publications) {
      hastenPublish(t, { repo: repoName, channel: channelName }, now);
    }
  });
}

/** Staging des générations purgées qui publiaient le contenu, sauf celles qu'une cible active encore. */
async function removePurgedStaging(deps: PublishDeps, publications: readonly ArtifactPublication[]): Promise<void> {
  const byChannel = new Map<string, ArtifactPublication[]>();
  for (const publication of publications) {
    byChannel.set(publication.channelId, [...(byChannel.get(publication.channelId) ?? []), publication]);
  }
  for (const [channelId, generations] of byChannel) {
    const [first] = generations;
    if (first === undefined) continue;
    const publisher = publisherFor(deps.publishers, first.repoFormat);
    const channel = { publisher, channelId, repoName: first.repoName, channelName: first.channelName };
    await removeUnservedStaging(
      deps,
      channel,
      generations.map((generation) => generation.number),
    );
  }
}

/**
 * Chemins à supprimer sur la cible : ceux du contenu retiré, sauf ceux que la cible a reçus depuis pour un
 * autre contenu (republication au même chemin entre deux passages du job). `target_file` fait foi : un
 * chemin enregistré pour le contenu retiré est supprimé même si une génération l'attribue à un autre (son
 * envoi a été refusé, le fichier servi est toujours le contenu retiré) ; un chemin absent de `target_file`
 * est supprimé quand même (fail closed), la publication suivante renvoie le fichier s'il était légitime.
 */
function removablePaths(
  deps: PublishDeps,
  target: PublishTarget,
  retired: ReadonlySet<string>,
  paths: readonly string[],
): string[] {
  const known = targetFileArtifacts(deps.db, target.name, paths);
  return paths.filter((path) => {
    const onTarget = known.get(path);
    return onTarget === undefined || retired.has(onTarget);
  });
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
export async function removeRetiredFiles(
  deps: PublishDeps,
  newId: () => string,
  packageId: string,
): Promise<RetireCleanupResult> {
  const record = findPackageById(deps.db, packageId);
  if (record === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  await waitForChannelWriters(deps, record.repoId);
  if (isPublishableAgain(deps, packageId)) return { paths: [], targets: [] };
  // Relu après la barrière : une génération enregistrée pendant l'attente est comprise.
  const publications = artifactPublications(deps.db, record.repoId, record.artifact);
  const retired = artifactFamily(deps.db, record.artifact);
  const paths = retiredPaths(deps, publications);
  if (paths.length === 0) return { paths, targets: [] };
  purgeLateGenerations(deps, newId, packageId, publications);
  hastenRepublication(deps, publications);
  await removePurgedStaging(deps, publications);

  const done: string[] = [];
  const failed: string[] = [];
  for (const target of deps.targets) {
    await deps.locks.run(targetLockKey(target.name), async () => {
      if (isPublishableAgain(deps, packageId)) return;
      const removable = removablePaths(deps, target, retired, paths);
      try {
        if (removable.length > 0) await target.remove(removable);
      } catch (error) {
        recordFailure(deps, target, packageId, error);
        failed.push(target.name);
        return;
      }
      recordRemoval(deps, target, packageId, removable);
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
export function retireJobHandler(deps: PublishDeps, newId: () => string): JobHandler {
  return async (job) => {
    const payload = retirePayload.parse(job.payload);
    await removeRetiredFiles(deps, newId, payload.package);
  };
}
