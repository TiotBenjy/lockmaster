import { unfinishedJobs } from '#db/repos/jobs.js';
import { findGeneration, lastGeneration, targetGenerations } from '#db/repos/publication.js';
import type { GenerationRecord } from '#db/repos/publication.types.js';
import type { ChannelRecord, RepositoryRecord } from '#db/repos/repositories.js';
import { listChannels, listRepositories } from '#db/repos/repositories.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { enqueuePublish, enqueueResync, PUBLISH_JOB_KIND, RESYNC_JOB_KIND } from './job.js';
import { publisherFor } from './publishers.js';
import { errorCode, errorKind } from './push.js';
import type { GenerationExpiry, RenewalReason } from './renewal.types.js';
import { readStaged, stagedDirectory, stagedFilesDigest } from './staging.js';
import type { PublishDeps } from './types.js';
import { hasElapsed, LATE_RATIO, RENEWAL_RATIO } from './validity.js';

// Renouvellement de Valid-Until (docs/03 §2.4, ADR-0003) : un canal sans nouveau paquet est republié à
// mi-validité, sinon apt finit par refuser son index. Ce contrôle ne publie rien : il met des jobs en file.
//
// L'échéance est lue dans les fichiers signés relus en staging, pas calculée depuis valid_until_days : c'est
// celle que les clients appliquent, même si la configuration a changé depuis la publication. Le publieur la
// donne (`expiresAt`), donc un format sans échéance est ignoré sans être nommé ici.
//
// Il rattrape aussi une publication abandonnée après un retrait (docs/04 §5) : une génération purgée cite un
// paquet retiré, et la servir plus longtemps est pire que la laisser expirer.

/** Écart entre deux publications d'un même passage : le temps d'en exécuter une, et de laisser passer un retrait. */
const PUBLISH_SPACING_MS = 30_000;

interface PublishedChannel {
  repo: RepositoryRecord;
  channel: ChannelRecord;
  /** Dernière génération construite, même purgée, et même si aucune cible n'a encore basculé dessus. */
  latest: GenerationRecord;
}

interface ServedGeneration {
  target: string;
  number: number;
  isPurged: boolean;
  expiry: GenerationExpiry;
}

function publishedChannels(deps: PublishDeps): PublishedChannel[] {
  const published: PublishedChannel[] = [];
  for (const repo of listRepositories(deps.db)) {
    for (const channel of listChannels(deps.db, repo.id)) {
      if (channel.currentGeneration === null) continue;
      const latest = lastGeneration(deps.db, channel.id);
      if (latest !== undefined) published.push({ repo, channel, latest });
    }
  }
  return published;
}

async function readExpiry(
  deps: PublishDeps,
  { repo, channel }: PublishedChannel,
  generation: GenerationRecord,
): Promise<GenerationExpiry> {
  const isClockBehind = deps.clock.now().getTime() < generation.createdAt;
  const unknown: GenerationExpiry = { kind: 'unknown', cause: isClockBehind ? 'clock' : 'staging' };
  const publisher = publisherFor(deps.publishers, repo.format);
  const directory = publisher.generationDirectory(repo.name, channel.name, generation.number);
  let files: Map<string, Uint8Array> | null;
  try {
    files = await readStaged(stagedDirectory(deps.stagingDir, directory));
  } catch (error) {
    const isInvalid = error instanceof LockmasterError && error.code === 'PUBLISH_STAGING_INVALID';
    if (isInvalid) return unknown;
    throw error;
  }
  if (files === null) return unknown;
  // Un staging altéré pourrait annoncer une échéance lointaine et empêcher le renouvellement.
  const isIntact = generation.filesSha256 === null || generation.filesSha256 === stagedFilesDigest(files);
  if (!isIntact) return unknown;
  const expiresAt = publisher.expiresAt(files);
  if (expiresAt === null) return { kind: 'never' };
  if (isClockBehind) return unknown;
  return { kind: 'dated', createdAt: generation.createdAt, expiresAt: expiresAt.getTime() };
}

/**
 * Un staging illisible vaut échéance atteinte : mieux vaut republier que laisser le canal expirer. Pas une
 * horloge reculée : la nouvelle génération serait signée à une date fausse, et expirerait plus tôt.
 */
function isRenewalDue(expiry: GenerationExpiry, now: number): boolean {
  if (expiry.kind === 'never') return false;
  if (expiry.kind === 'unknown') return expiry.cause === 'staging';
  return hasElapsed(expiry, RENEWAL_RATIO, now);
}

/**
 * Génération que les liens de la cible désignent : l'active, ou celle dont une resynchronisation a échoué
 * après sa bascule (état `failed`, mais toujours servie).
 */
function servedNumber(deps: PublishDeps, target: string, channelId: string): number | null {
  const onTarget = targetGenerations(deps.db, target, channelId);
  const active = onTarget.find((generation) => generation.state === 'active');
  if (active !== undefined) return active.number;
  const interrupted = onTarget.find(
    ({ state, activatedAt }) => activatedAt !== null && (state === 'failed' || state === 'pushing'),
  );
  return interrupted?.number ?? null;
}

async function readServed(
  deps: PublishDeps,
  published: PublishedChannel,
  latestExpiry: GenerationExpiry,
): Promise<ServedGeneration[]> {
  const served: ServedGeneration[] = [];
  for (const { name: target } of deps.targets) {
    const number = servedNumber(deps, target, published.channel.id);
    if (number === null) continue;
    const generation = findGeneration(deps.db, published.channel.id, number);
    let expiry: GenerationExpiry = { kind: 'unknown', cause: 'staging' };
    if (number === published.latest.number) expiry = latestExpiry;
    else if (generation !== undefined) expiry = await readExpiry(deps, published, generation);
    served.push({ target, number, isPurged: generation?.state === 'purged', expiry });
  }
  return served;
}

/** Index servi proche de son expiration, ou dont l'échéance est inconnue : répété à chaque passage. */
function alertIfAtRisk(deps: PublishDeps, { repo, channel }: PublishedChannel, served: ServedGeneration): void {
  const now = deps.clock.now().getTime();
  const { target, number, expiry } = served;
  if (expiry.kind === 'unknown') {
    // Sans ce signal, un index pourrait expirer chez les clients sans que `publish.renewal.late` paraisse.
    deps.logger.error(
      { event: 'publish.renewal.unknown', repo: repo.name, channel: channel.name, target, number, cause: expiry.cause },
      'expiry of the served repository index is unknown',
    );
    return;
  }
  if (expiry.kind === 'never' || !hasElapsed(expiry, LATE_RATIO, now)) return;
  const expired = now >= expiry.expiresAt;
  const expiresAt = new Date(expiry.expiresAt).toISOString();
  deps.logger.error(
    { event: 'publish.renewal.late', repo: repo.name, channel: channel.name, target, number, expiresAt, expired },
    expired ? 'repository index expired, clients refuse it' : 'repository index not renewed, about to expire',
  );
}

/** Raison de remplacer une génération, ou null s'il n'y a pas lieu de le faire maintenant. */
function renewalReason(isPurged: boolean, expiry: GenerationExpiry, now: number): RenewalReason | null {
  if (isPurged) return 'generation_purged';
  if (!isRenewalDue(expiry, now)) return null;
  return expiry.kind === 'unknown' ? 'expiry_unknown' : 'valid_until';
}

/**
 * Attente avant la publication, selon le nombre de jobs déjà demandés dans ce passage. Après un long arrêt, tous
 * les canaux peuvent être dus : mis en file ensemble, ils feraient attendre un retrait demandé ensuite. Jamais
 * plus de la moitié du temps restant ; un index expiré, purgé ou d'échéance inconnue n'attend pas.
 */
function publishDelay(published: PublishedChannel, expiry: GenerationExpiry, queuedBefore: number, now: number) {
  if (published.latest.state === 'purged' || expiry.kind !== 'dated') return 0;
  const remaining = expiry.expiresAt - now;
  if (remaining <= 0) return 0;
  return Math.min(queuedBefore * PUBLISH_SPACING_MS, Math.floor(remaining / 2));
}

interface RenewalAudit {
  action: 'publish.request' | 'publish.target.resync';
  target: string;
  details: Record<string, string | number>;
}

/** Mise en file et audit dans la même transaction (invariant 9) ; faux si la demande attendait déjà. */
function requestJob(deps: PublishDeps, audit: RenewalAudit, enqueue: (t: Tx, now: number) => boolean): boolean {
  const now = deps.clock.now().getTime();
  return deps.transaction((t) => {
    if (!enqueue(t, now)) return false;
    const details = { ...audit.details, jobs: 1 };
    deps.recorder.record(t, { at: now, actor: deps.actor, ip: null, ...audit, details });
    return true;
  });
}

/** Cibles qui attendent déjà un job pour ce canal ; null si une publication de toutes les cibles attend. */
function waitingTargets(deps: PublishDeps, repo: string, channel: string): Set<unknown> | null {
  // La clé de regroupement ne suffit pas : un job en cours, ou repris après un arrêt brutal, n'en a plus.
  const ofChannel = (kind: string) =>
    unfinishedJobs(deps.db, kind).filter(({ payload }) => payload['repo'] === repo && payload['channel'] === channel);
  if (ofChannel(PUBLISH_JOB_KIND).length > 0) return null;
  return new Set(ofChannel(RESYNC_JOB_KIND).map(({ payload }) => payload['target']));
}

/**
 * Dernière génération purgée ou à mi-validité : publication du canal. Sinon, resynchronisation des seules cibles
 * restées sur une génération plus ancienne, purgée ou à mi-validité : republier à chaque passage pendant la
 * panne d'une cible empilerait des générations. Rend le nombre de jobs mis en file.
 */
function requestRenewal(
  deps: PublishDeps,
  newId: () => string,
  published: PublishedChannel,
  latestExpiry: GenerationExpiry,
  served: readonly ServedGeneration[],
  queuedBefore: number,
): number {
  const repo = published.repo.name;
  const channel = published.channel.name;
  const waiting = waitingTargets(deps, repo, channel);
  if (waiting === null) return 0;
  // Publié pendant la lecture du staging : ce qui a été lu ne vaut plus, le passage suivant décidera.
  const isOutdated = lastGeneration(deps.db, published.channel.id)?.number !== published.latest.number;
  if (isOutdated) return 0;

  const now = deps.clock.now().getTime();
  const reason = renewalReason(published.latest.state === 'purged', latestExpiry, now);
  if (reason !== null) {
    const details = { reason, number: published.latest.number };
    const audit = { action: 'publish.request' as const, target: `${repo}/${channel}`, details };
    const delay = publishDelay(published, latestExpiry, queuedBefore, now);
    const isQueued = requestJob(deps, audit, (t, at) =>
      enqueuePublish(t, { id: newId(), repo, channel, now: at + delay, createdBy: null }),
    );
    return isQueued ? 1 : 0;
  }

  let count = 0;
  for (const { target, number, isPurged, expiry } of served) {
    if (number === published.latest.number || waiting.has(target)) continue;
    const lagReason = renewalReason(isPurged, expiry, now);
    if (lagReason === null) continue;
    const details = { reason: lagReason, repo, channel, number };
    const isQueued = requestJob(deps, { action: 'publish.target.resync', target, details }, (t, at) =>
      enqueueResync(t, { id: newId(), repo, channel, target, now: at, createdBy: null }),
    );
    if (isQueued) count++;
  }
  return count;
}

/**
 * Contrôle chaque canal déjà publié ; rend le nombre de jobs mis en file. Une erreur sur un canal n'empêche
 * pas le contrôle des autres. Après `signal`, la base n'est plus touchée (elle se ferme à l'arrêt).
 */
export async function checkRenewals(deps: PublishDeps, newId: () => string, signal: AbortSignal): Promise<number> {
  let count = 0;
  for (const published of publishedChannels(deps)) {
    try {
      const latestExpiry = await readExpiry(deps, published, published.latest);
      if (signal.aborted) return count;
      const served = await readServed(deps, published, latestExpiry);
      if (signal.aborted) return count;
      for (const generation of served) alertIfAtRisk(deps, published, generation);
      count += requestRenewal(deps, newId, published, latestExpiry, served, count);
    } catch (error) {
      if (signal.aborted) return count;
      deps.logger.error({
        event: 'publish.renewal.check_failed',
        repo: published.repo.name,
        channel: published.channel.name,
        code: errorCode(error, 'PUBLISH_RENEWAL_CHECK_FAILED'),
        ...errorKind(error),
      });
    }
  }
  return count;
}
