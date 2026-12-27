import { z } from 'zod';
import { enqueueJob } from '#db/repos/jobs.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { JobHandler } from '#jobs/types.js';
import { publishChannel, resyncTarget } from './service.js';
import type { PublishDeps } from './types.js';

// Jobs de publication (docs/01 §4, R2) : toute publication passe par la file, exécutée par `serve`, seul
// processus qui publie. Une seule publication par canal attend à la fois (clé de regroupement) : dix
// uploads rapprochés donnent une génération, pas dix. Une cible en échec reçoit un job de
// resynchronisation, rejoué par la file (délai croissant) tant qu'elle reste en panne.

export const PUBLISH_JOB_KIND = 'publish';
export const RESYNC_JOB_KIND = 'publish.resync';
/** Premier essai de resynchronisation : laisse à une panne passagère le temps de se résorber. */
const FIRST_RESYNC_DELAY_MS = 30_000;

const channelSchema = { repo: z.string().min(1).max(64), channel: z.string().min(1).max(32) };
const publishPayload = z.strictObject(channelSchema);
const resyncPayload = z.strictObject({ ...channelSchema, target: z.string().min(1).max(32) });

export interface PublishRequest {
  id: string;
  repo: string;
  channel: string;
  now: number;
  createdBy: string | null;
}

export interface ResyncRequest extends PublishRequest {
  target: string;
}

/** Met en file la publication d'un canal ; rend faux si une publication de ce canal attend déjà. */
export function enqueuePublish(t: Tx, request: PublishRequest): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: PUBLISH_JOB_KIND,
    payload: { repo: request.repo, channel: request.channel },
    dedupeKey: `publish:${request.repo}:${request.channel}`,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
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

/** Publie un canal, puis met en file la resynchronisation de chaque cible en échec. */
export function publishJobHandler(deps: PublishDeps, newId: () => string): JobHandler {
  return async (job) => {
    const payload = publishPayload.parse(job.payload);
    const result = await publishChannel(deps, payload.repo, payload.channel);
    const failed = result.targets.filter((outcome) => outcome.status === 'failed');
    if (failed.length === 0) return;
    const runAfter = deps.clock.now().getTime() + FIRST_RESYNC_DELAY_MS;
    deps.transaction((t) => {
      for (const outcome of failed) {
        const request = { id: newId(), ...payload, target: outcome.target, now: runAfter, createdBy: null };
        enqueueResync(t, request);
      }
    });
  };
}

/** Resynchronise une cible ; échoue (et sera rejoué) tant que la cible reste en panne. */
export function resyncJobHandler(deps: PublishDeps): JobHandler {
  return async (job) => {
    const payload = resyncPayload.parse(job.payload);
    const outcome = await resyncTarget(deps, payload.target, payload.repo, payload.channel);
    if (outcome?.status === 'failed') {
      throw new LockmasterError('TARGET_RESYNC_FAILED', `cible ${payload.target} toujours en échec (${outcome.code})`);
    }
  };
}
