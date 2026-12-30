import type { AuditRecorder } from '#audit/types.js';
import type { Db } from '#db/connection.js';
import { keptGenerations } from '#db/repos/publication.js';
import { listChannels, listRepositories } from '#db/repos/repositories.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { enqueuePublish, enqueueResync } from './job.js';
import type { PublishSelection, RequestContext } from './requests.types.js';

// Demandes de publication venues de l'API ou de la CLI : elles mettent des jobs en file, jamais ne
// publient elles-mêmes (seul `serve` publie, ADR-0003). Chaque demande est auditée dans la transaction
// qui met les jobs en file.

interface ChannelRef {
  repo: string;
  channel: string;
  hasGeneration: boolean;
}

function allChannels(db: Db): ChannelRef[] {
  return listRepositories(db).flatMap((repo) =>
    listChannels(db, repo.id).map((channel) => ({
      repo: repo.name,
      channel: channel.name,
      hasGeneration: keptGenerations(db, channel.id).length > 0,
    })),
  );
}

function selectChannels(db: Db, selection: PublishSelection): ChannelRef[] {
  const channels = allChannels(db);
  if (selection.repo === null) return channels;
  const ofRepo = channels.filter((channel) => channel.repo === selection.repo);
  if (ofRepo.length === 0) throw new LockmasterError('REPO_NOT_FOUND', `dépôt inconnu : ${selection.repo}`);
  if (selection.channel === null) return ofRepo;
  const selected = ofRepo.filter((channel) => channel.channel === selection.channel);
  if (selected.length === 0) throw new LockmasterError('CHANNEL_NOT_FOUND', `canal inconnu : ${selection.channel}`);
  return selected;
}

function audit(
  recorder: AuditRecorder,
  t: Tx,
  context: RequestContext,
  action: string,
  target: string,
  count: number,
): void {
  recorder.record(t, {
    at: context.now,
    actor: context.actor,
    ip: context.ip,
    action,
    target,
    details: { jobs: count },
  });
}

/**
 * Met en file la resynchronisation de chaque canal déjà publié vers une cible (nouvelle cible, cible
 * restaurée). Rend le nombre de jobs mis en file ; une cible inconnue lève TARGET_NOT_FOUND.
 */
export function requestTargetResync(
  db: Db,
  recorder: AuditRecorder,
  targetNames: readonly string[],
  target: string,
  context: RequestContext,
): number {
  if (!targetNames.includes(target)) throw new LockmasterError('TARGET_NOT_FOUND', `cible inconnue : ${target}`);
  const published = allChannels(db).filter((channel) => channel.hasGeneration);
  return tx(db, (t) => {
    let queued = 0;
    for (const channel of published) {
      const request = { id: context.newId(), repo: channel.repo, channel: channel.channel, target };
      if (enqueueResync(t, { ...request, now: context.now, createdBy: null })) queued++;
    }
    audit(recorder, t, context, 'publish.target.resync', target, queued);
    return queued;
  });
}

/**
 * Met en file la publication des canaux choisis, ou leur resynchronisation vers une seule cible
 * (`selection.target`). Rend le nombre de jobs mis en file (un job déjà en attente n'est pas doublé).
 */
export function requestPublish(
  db: Db,
  recorder: AuditRecorder,
  targetNames: readonly string[],
  selection: PublishSelection,
  context: RequestContext,
): number {
  const target = selection.target;
  if (target !== null && !targetNames.includes(target)) {
    throw new LockmasterError('TARGET_NOT_FOUND', `cible inconnue : ${target}`);
  }
  const channels = selectChannels(db, selection);
  return tx(db, (t) => {
    let queued = 0;
    for (const channel of channels) {
      const request = {
        id: context.newId(),
        repo: channel.repo,
        channel: channel.channel,
        now: context.now,
        createdBy: null,
      };
      let enqueued: boolean;
      if (target === null) enqueued = enqueuePublish(t, request);
      else enqueued = enqueueResync(t, { ...request, target });
      if (enqueued) queued++;
    }
    audit(recorder, t, context, 'publish.request', selection.repo ?? 'all', queued);
    return queued;
  });
}
