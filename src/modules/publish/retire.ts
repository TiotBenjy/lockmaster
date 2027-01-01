import { findPackageById, removeChannelEntry } from '#db/repos/packages.js';
import type { PackageRecord } from '#db/repos/packages.types.js';
import { setGenerationState } from '#db/repos/publication.js';
import { artifactPublications, packageChannels } from '#db/repos/retirement.js';
import type { ArtifactPublication, PackageChannel } from '#db/repos/retirement.types.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { transitionPackage } from '#pipeline/transition.js';
import type { TransitionInput } from '#pipeline/transition.types.js';
import { enqueuePublish, hastenPublish } from './job.js';
import type { PurgedGeneration, RetireCause, RetireDeps, RetireOutcome, RetireRequest } from './retire.types.js';
import { enqueueRetireCleanup } from './retire-job.js';

// Retrait d'un paquet publié (docs/04 §5, S11, ADR-0003), dans la transaction de l'appelant. L'état change
// d'abord (le paquet n'est plus `approved`, donc plus éligible à une génération), avec l'audit `pkg.retire`
// dans la même transaction (invariant 9) ; le paquet quitte tous ses canaux ; toute génération qui publiait
// son contenu est marquée `purged` (plus de rollback vers elle, ni vers un snapshot qui l'épingle) ; puis la
// publication de chaque canal touché et la suppression du fichier sur les cibles (job `publish.retire`) sont
// mises en file. Aucune écriture vers une cible ici : elles suivent par les jobs, rejouables.

/** État d'arrivée de chaque cause : revue pour une CVE, rejet définitif de cause malware. */
const IS_RETIRED: Readonly<Record<RetireCause, (record: PackageRecord) => boolean>> = {
  cve: (record) => record.state === 'pending_review',
  malware: (record) => record.state === 'rejected' && record.rejection === 'malware',
};

/** Déjà retiré : dans l'état d'arrivée, hors de tout canal, et publié auparavant (sinon rien à retirer). */
function isAlreadyRetired(
  record: PackageRecord,
  cause: RetireCause,
  channels: readonly PackageChannel[],
  publications: readonly ArtifactPublication[],
): boolean {
  if (!IS_RETIRED[cause](record)) return false;
  return channels.length === 0 && publications.length > 0;
}

function transitionOf(request: RetireRequest): TransitionInput {
  const common = { packageId: request.packageId, actor: request.actor, ip: request.ip ?? null, now: request.now };
  const details = { retire: request.cause };
  if (request.cause === 'malware') return { ...common, event: 'malware_found', details };
  return { ...common, event: 'rematch_retire', decision: request.decision, details };
}

/** Marque `purged` les générations non purgées qui publient le contenu ; rend celles qui l'ont été. */
function purgeGenerations(t: Tx, publications: readonly ArtifactPublication[]): PurgedGeneration[] {
  const purged: PurgedGeneration[] = [];
  const seen = new Set<string>();
  for (const publication of publications) {
    const key = `${publication.channelId}:${publication.number}`;
    const isAlreadyPurged = publication.generationState === 'purged' || seen.has(key);
    seen.add(key);
    if (isAlreadyPurged) continue;
    setGenerationState(t, publication.channelId, publication.number, 'purged');
    purged.push({ channel: publication.channelName, number: publication.number });
  }
  return purged;
}

/** Canaux à republier : ceux qui contenaient le paquet et ceux dont une génération le publiait. */
function channelsToRepublish(
  channels: readonly PackageChannel[],
  publications: readonly ArtifactPublication[],
): PackageChannel[] {
  const byId = new Map<string, PackageChannel>();
  for (const channel of [...channels, ...publications]) {
    const { channelId, channelName, repoName } = channel;
    byId.set(channelId, { channelId, channelName, repoName });
  }
  return [...byId.values()].sort((a, b) => a.channelName.localeCompare(b.channelName));
}

/**
 * Retire un paquet `approved` de tous ses canaux et de toutes les cibles. Un malware peut aussi viser un
 * paquet en revue (docs/04 §1). Un paquet déjà retiré pour la même cause rend `already_retired` sans rien
 * changer, sinon PKG_STATE_CONFLICT (transition refusée) ou PKG_NOT_FOUND.
 */
export function retirePackage(t: Tx, deps: RetireDeps, request: RetireRequest): RetireOutcome {
  const record = findPackageById(t, request.packageId);
  if (record === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const channels = packageChannels(t, record.id);
  const publications = artifactPublications(t, record.repoId, record.artifact);
  const cleanup = { id: deps.newId(), packageId: record.id, now: request.now };

  if (isAlreadyRetired(record, request.cause, channels, publications)) {
    // Rien ne change ; le nettoyage des cibles est remis en file s'il n'y attend plus (dédoublonné).
    enqueueRetireCleanup(t, cleanup);
    return { status: 'already_retired', state: record.state, channels: [], purged: 0 };
  }

  const to = transitionPackage(t, deps, transitionOf(request));
  for (const channel of channels) removeChannelEntry(t, channel.channelId, record.id);
  const purged = purgeGenerations(t, publications);
  const republished = channelsToRepublish(channels, publications);
  for (const channel of republished) {
    const publish = { id: deps.newId(), repo: channel.repoName, channel: channel.channelName, now: request.now };
    enqueuePublish(t, { ...publish, createdBy: null });
    hastenPublish(t, publish, request.now);
  }
  // Sans condition : une génération en cours de construction peut encore contenir le paquet (le job la
  // purge après avoir attendu les écrivains des canaux) ; le job est idempotent.
  enqueueRetireCleanup(t, cleanup);

  const channelNames = republished.map((channel) => channel.channelName);
  deps.recorder.record(t, {
    at: request.now,
    actor: request.actor,
    ip: request.ip ?? null,
    action: 'pkg.retire',
    target: record.id,
    details: { cause: request.cause, from: record.state, to, channels: channelNames, generations: purged },
  });
  return { status: 'retired', state: to, channels: channelNames, purged: purged.length };
}
