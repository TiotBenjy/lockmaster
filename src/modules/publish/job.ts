import { z } from 'zod';
import { bringJobForward, capJobDelay, enqueueJob } from '#db/repos/jobs.js';
import { activeGenerationsOnTarget } from '#db/repos/publication.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { PROMPT_RETRY_MS } from '#jobs/runner.js';
import type { JobHandler } from '#jobs/types.js';
import type { ChannelName, PublishRequest, ResyncRequest, VerifyJobOptions } from './job.types.js';
import { publishChannel, resyncTarget } from './service.js';
import type { PublishDeps, PublishResult } from './types.js';
import { verifyTarget } from './verify.js';

// Jobs de publication (docs/01 §4, R2) : toute publication passe par la file, exécutée par `serve`, seul
// processus qui publie. Une seule publication par canal attend à la fois (clé de regroupement) : dix
// uploads rapprochés donnent une génération, pas dix. Une cible en échec reçoit un job de
// resynchronisation, rejoué par la file (délai croissant) tant qu'elle reste en panne.

export const PUBLISH_JOB_KIND = 'publish';
export const RESYNC_JOB_KIND = 'publish.resync';
export const VERIFY_JOB_KIND = 'publish.verify';
/** Premier essai de resynchronisation : laisse à une panne passagère le temps de se résorber. */
const FIRST_RESYNC_DELAY_MS = 30_000;

const channelSchema = { repo: z.string().min(1).max(64), channel: z.string().min(1).max(32) };
const publishPayload = z.strictObject(channelSchema);
const resyncPayload = z.strictObject({ ...channelSchema, target: z.string().min(1).max(32) });
const verifyPayload = z.strictObject({ target: z.string().min(1).max(32) });

function publishKey({ repo, channel }: ChannelName): string {
  return `publish:${repo}:${channel}`;
}

/**
 * Met en file la publication d'un canal ; rend faux si une publication de ce canal attend déjà. Celle-ci est
 * avancée si elle était différée (renouvellement étalé) : après un retrait, l'index servi citerait jusque-là
 * un fichier supprimé.
 */
export function enqueuePublish(t: Tx, request: PublishRequest): boolean {
  const dedupeKey = publishKey(request);
  const isQueued = enqueueJob(t, {
    id: request.id,
    kind: PUBLISH_JOB_KIND,
    payload: { repo: request.repo, channel: request.channel },
    dedupeKey,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
  if (!isQueued) bringJobForward(t, dedupeKey, request.now);
  return isQueued;
}

/**
 * Après un retrait, la publication en file du canal attend une minute au plus, même après plusieurs échecs ou arrêts
 * brutaux : l'index servi cite un paquet dont le fichier est supprimé.
 */
export function hastenPublish(t: Tx, channel: ChannelName, now: number): void {
  capJobDelay(t, publishKey(channel), now + PROMPT_RETRY_MS);
}

/** Met en file la resynchronisation d'un canal sur une cible ; une seule attend à la fois. */
export function enqueueResync(t: Tx, request: ResyncRequest): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: RESYNC_JOB_KIND,
    payload: { target: request.target, repo: request.repo, channel: request.channel },
    dedupeKey: `resync:${request.target}:${request.repo}:${request.channel}`,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
}

/** Met en file la vérification d'une cible ; une seule attend à la fois. */
export function enqueueVerify(t: Tx, request: { id: string; target: string; now: number }): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: VERIFY_JOB_KIND,
    payload: { target: request.target },
    dedupeKey: `verify:${request.target}`,
    runAfter: request.now,
    createdBy: null,
  });
}

/**
 * Publie un canal, puis met en file la resynchronisation de chaque cible en échec et la vérification
 * (HTTP et dérive) de chaque cible qui a basculé.
 */
/**
 * Publie le canal ; rend null si un paquet de la génération a été retiré pendant la construction : le
 * retrait a déjà mis en file la publication du canal, rejouer ce job n'apporterait rien.
 */
async function publishUnlessContentChanged(
  deps: PublishDeps,
  repo: string,
  channel: string,
): Promise<PublishResult | null> {
  try {
    return await publishChannel(deps, repo, channel);
  } catch (error) {
    const isContentChanged = error instanceof LockmasterError && error.code === 'PUBLISH_CONTENT_CHANGED';
    if (!isContentChanged) throw error;
    deps.logger.info({ event: 'publish.content_changed', repo, channel });
    return null;
  }
}

export function publishJobHandler(deps: PublishDeps, newId: () => string): JobHandler {
  return async (job) => {
    const payload = publishPayload.parse(job.payload);
    const result = await publishUnlessContentChanged(deps, payload.repo, payload.channel);
    if (result === null) return;
    const now = deps.clock.now().getTime();
    deps.transaction((t) => {
      for (const outcome of result.targets) {
        if (outcome.status === 'active') {
          enqueueVerify(t, { id: newId(), target: outcome.target, now });
          continue;
        }
        const runAfter = now + FIRST_RESYNC_DELAY_MS;
        enqueueResync(t, { id: newId(), ...payload, target: outcome.target, now: runAfter, createdBy: null });
      }
    });
  };
}

/** Écarts qu'une resynchronisation répare : fichier d'état, liens de suite, zone privée, contenu servi. */
const REPAIRABLE = new Set(['state', 'link', 'private', 'http']);

/**
 * Vérifie une cible ; un écart réparable fait mettre en file la resynchronisation de chaque canal servi
 * par la cible. Une entrée inattendue n'est pas supprimée : elle est signalée (audit et journal).
 */
export function verifyJobHandler(options: VerifyJobOptions): JobHandler {
  return async (job, signal) => {
    const payload = verifyPayload.parse(job.payload);
    const target = options.publish.targets.find((candidate) => candidate.name === payload.target);
    const endpoint = options.endpoints.find((candidate) => candidate.name === payload.target);
    if (target === undefined || endpoint === undefined) return;
    const check = await verifyTarget(options.verify, target, endpoint, signal);
    // Cible illisible (volume non monté) : un envoi recréerait l'arborescence sous le point de montage.
    const isUnavailable = check.problems.some((problem) => problem.kind === 'unavailable');
    const needsResync = check.problems.some((problem) => REPAIRABLE.has(problem.kind));
    if (isUnavailable || !needsResync) return;
    const now = options.publish.clock.now().getTime();
    options.publish.transaction((t) => {
      for (const active of activeGenerationsOnTarget(options.publish.db, target.name)) {
        const request = { id: options.newId(), repo: active.repo, channel: active.suite, target: target.name };
        enqueueResync(t, { ...request, now, createdBy: null });
      }
    });
  };
}

/**
 * Aucun rejeu ne réparerait ces erreurs : le même staging serait relu. PUBLISH_SIGNATURE_UNVERIFIABLE n'en
 * fait pas partie : la cause est l'horloge ou le certificat, qu'une nouvelle publication ne corrige pas.
 */
const REBUILD_CODES = new Set(['PUBLISH_GENERATION_STALE', 'PUBLISH_STAGING_MISSING', 'PUBLISH_STAGING_INVALID']);

/** Vrai si la génération relue en staging ne doit plus être renvoyée (expirée, absente, invalide). */
function needsRebuild(error: unknown): boolean {
  if (!(error instanceof LockmasterError)) return false;
  return REBUILD_CODES.has(error.code);
}

/**
 * Resynchronise une cible ; échoue (et sera rejoué) tant que la cible reste en panne. Une génération
 * périmée, absente du staging ou corrompue fait mettre en file une nouvelle publication du canal à la place.
 */
export function resyncJobHandler(deps: PublishDeps, newId: () => string): JobHandler {
  return async (job) => {
    const payload = resyncPayload.parse(job.payload);
    let outcome: Awaited<ReturnType<typeof resyncTarget>>;
    try {
      outcome = await resyncTarget(deps, payload.target, payload.repo, payload.channel);
    } catch (error) {
      if (!needsRebuild(error)) throw error;
      const now = deps.clock.now().getTime();
      const request = { id: newId(), repo: payload.repo, channel: payload.channel, now, createdBy: null };
      deps.transaction((t) => enqueuePublish(t, request));
      return;
    }
    if (outcome?.status === 'failed') {
      throw new LockmasterError('TARGET_RESYNC_FAILED', `cible ${payload.target} toujours en échec (${outcome.code})`);
    }
  };
}
