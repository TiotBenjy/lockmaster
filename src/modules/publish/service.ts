import {
  activateGeneration,
  generationEntries,
  keptGenerations,
  markTargetFailed,
  setGenerationState,
  targetGenerations,
} from '#db/repos/publication.js';
import type { ChannelRecord, RepositoryRecord } from '#db/repos/repositories.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import { buildGeneration, generationPaths } from './build.js';
import { channelLockKey, targetLockKey } from './locks.js';
import type { PublishedKey } from './publisher.types.js';
import { publisherFor } from './publishers.js';
import { errorCode, errorKind, finishOnTarget, pushUntilSwitch } from './push.js';
import { readStaged, removeStaged, stagedDirectory, stagedFilesDigest } from './staging.js';
import type { BuiltGeneration, PublishDeps, PublishResult, TargetOutcome } from './types.js';

// Publication d'un canal (ADR-0003) : une génération construite une fois, puis envoyée sur chaque cible.
// Une cible en échec n'empêche ni les autres ni la suite (son état passe à `failed` avec un code stable) ;
// le job `publish` met alors en file sa resynchronisation (`resyncTarget`), qui renvoie la même
// génération et est rejouée tant que la cible reste en panne. La génération devient l'actuelle du
// canal dès qu'une cible a basculé. Un seul écrivain par canal, une seule publication à la fois par
// cible : voir locks.ts.

/** Une génération à moins d'un jour de sa péremption n'est plus renvoyée : elle est reconstruite. */
const STALE_MARGIN_MS = 86_400_000;

/** États d'une génération sur une cible qui la laissent sur disque. */
const ON_TARGET_STATES = new Set(['pushing', 'active', 'superseded', 'failed']);

function recordFailure(
  deps: PublishDeps,
  target: PublishDeps['targets'][number],
  built: BuiltGeneration,
  error: unknown,
): TargetOutcome {
  const code = errorCode(error, 'TARGET_UNAVAILABLE');
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    markTargetFailed(t, target.name, built.channelId, built.number, code);
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.target.failed',
      target: `${built.repoName}/${built.suite}`,
      details: { target: target.name, number: built.number, code },
    });
  });
  deps.logger.warn({
    event: 'publish.target.failed',
    target: target.name,
    repo: built.repoName,
    number: built.number,
    code,
    ...errorKind(error),
  });
  return { target: target.name, status: 'failed', number: built.number, code };
}

async function pushToTarget(
  deps: PublishDeps,
  target: PublishDeps['targets'][number],
  built: BuiltGeneration,
): Promise<TargetOutcome> {
  return deps.locks.run(targetLockKey(target.name), async () => {
    try {
      await pushUntilSwitch(deps, target, built);
    } catch (error) {
      return recordFailure(deps, target, built, error);
    }
    await finishOnTarget(deps, target, built);
    return { target: target.name, status: 'active', number: built.number };
  });
}

function isStillOnSomeTarget(deps: PublishDeps, channelId: string, number: number): boolean {
  return deps.targets.some((target) =>
    targetGenerations(deps.db, target.name, channelId).some(
      (generation) => generation.number === number && ON_TARGET_STATES.has(generation.state),
    ),
  );
}

/** Purge en base et en staging les générations au-delà des K conservées qui ne sont plus sur aucune cible. */
async function purgeOldGenerations(deps: PublishDeps, built: BuiltGeneration): Promise<void> {
  const beyondKept = keptGenerations(deps.db, built.channelId).slice(deps.generationsKept);
  for (const generation of beyondKept) {
    if (isStillOnSomeTarget(deps, built.channelId, generation.number)) continue;
    const directory = built.publisher.generationDirectory(built.repoName, built.suite, generation.number);
    await removeStaged(stagedDirectory(deps.stagingDir, directory));
    const at = deps.clock.now().getTime();
    deps.transaction((t) => {
      setGenerationState(t, built.channelId, generation.number, 'purged');
      deps.recorder.record(t, {
        at,
        actor: deps.actor,
        ip: null,
        action: 'publish.generation.purge',
        target: `${built.repoName}/${built.suite}`,
        details: { number: generation.number },
      });
    });
  }
}

function recordActivation(deps: PublishDeps, built: BuiltGeneration): void {
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    activateGeneration(t, built.channelId, built.number);
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.channel.activate',
      target: `${built.repoName}/${built.suite}`,
      details: { number: built.number },
    });
  });
}

/**
 * Staging falsifié ou corrompu : audité, car le job de resynchronisation finit en succès (il demande une
 * nouvelle publication) et un journal seul passerait inaperçu.
 */
function recordInvalidStaging(
  deps: PublishDeps,
  generation: { repo: string; channel: string; number: number },
  error: unknown,
): void {
  const { repo, channel, number } = generation;
  const code = errorCode(error, 'PUBLISH_STAGING_INVALID');
  const at = deps.clock.now().getTime();
  deps.transaction((t) =>
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.staging.invalid',
      target: `${repo}/${channel}`,
      details: { number, code },
    }),
  );
  deps.logger.warn({ event: 'publish.staging.invalid', repo, channel, number, code, ...errorKind(error) });
}

/** Fichiers en staging, ou null s'ils n'y sont pas ; une entrée inattendue (un lien) est auditée. */
async function readStagedGeneration(
  deps: PublishDeps,
  repo: string,
  channel: string,
  number: number,
  directory: string,
): Promise<Map<string, Uint8Array> | null> {
  try {
    return await readStaged(stagedDirectory(deps.stagingDir, directory));
  } catch (error) {
    const isInvalid = error instanceof LockmasterError && error.code === 'PUBLISH_STAGING_INVALID';
    if (isInvalid) recordInvalidStaging(deps, { repo, channel, number }, error);
    throw error;
  }
}

/** Génération déjà construite, relue en staging : jamais reconstruite pour une resynchronisation. */
async function stagedGeneration(
  deps: PublishDeps,
  repo: RepositoryRecord,
  channel: ChannelRecord,
  number: number,
  key: PublishedKey,
): Promise<BuiltGeneration> {
  const publisher = publisherFor(deps.publishers, repo.format);
  const paths = generationPaths(publisher, { repo, channel: channel.name, number });
  const files = await readStagedGeneration(deps, repo.name, channel.name, number, paths.directory);
  if (files === null) {
    throw new LockmasterError('PUBLISH_STAGING_MISSING', `génération ${number} absente du staging : republier`);
  }
  const entries = generationEntries(deps.db, channel.id, number);
  return {
    repoName: repo.name,
    channelId: channel.id,
    suite: channel.name,
    number,
    publisher,
    key,
    ...paths,
    files,
    entries,
  };
}

/**
 * Erreur à auditer pour un staging qui n'a pas l'empreinte enregistrée : celle de la vérification des
 * signatures si elle échoue aussi, plus précise. Une ancienne génération du canal, valide, n'en donne aucune.
 */
async function alterationCause(verifySignatures: () => Promise<void>): Promise<unknown> {
  try {
    await verifySignatures();
  } catch (error) {
    return error;
  }
  return new LockmasterError('PUBLISH_STAGING_INVALID', 'empreinte du staging différente de celle enregistrée');
}

/**
 * Une génération relue en staging est revérifiée avant d'être basculée (G3) : fichiers identiques à ceux
 * construits (empreinte enregistrée), signatures valides avec la clé du dépôt, index intacts et du bon canal
 * (sinon PUBLISH_STAGING_INVALID), péremption éventuelle (`Valid-Until`) assez loin pour que les clients ne la
 * refusent pas aussitôt (sinon PUBLISH_GENERATION_STALE). Dans les deux cas, l'appelant demande une nouvelle
 * publication au lieu de pousser.
 */
async function assertStillPublishable(
  deps: PublishDeps,
  repo: RepositoryRecord,
  built: BuiltGeneration,
  filesSha256: string,
): Promise<void> {
  const now = deps.clock.now();
  const generation = { repo, channel: built.suite, number: built.number };
  const refuse = (error: unknown): never => {
    recordInvalidStaging(deps, { repo: built.repoName, channel: built.suite, number: built.number }, error);
    throw new LockmasterError('PUBLISH_STAGING_INVALID', `génération ${built.number} invalide en staging : republier`);
  };
  const verifySignatures = () => built.publisher.verifySignatures(built.files, built.key.publicKey, now, generation);
  const isIntact = stagedFilesDigest(built.files) === filesSha256;
  if (!isIntact) refuse(await alterationCause(verifySignatures));
  try {
    await verifySignatures();
  } catch (error) {
    refuse(error);
  }
  const expiresAt = built.publisher.expiresAt(built.files);
  if (expiresAt === null) return;
  if (expiresAt.getTime() - now.getTime() < STALE_MARGIN_MS) {
    throw new LockmasterError(
      'PUBLISH_GENERATION_STALE',
      `génération ${built.number} expirée ou sur le point de l'être`,
    );
  }
}

/**
 * Renvoie sur une cible la dernière génération du canal, telle qu'elle a été signée (relue en staging).
 * Rend null si le canal n'a encore aucune génération. Une cible qui bascule rend la génération actuelle
 * du canal si aucune autre ne l'avait fait.
 */
export async function resyncTarget(
  deps: PublishDeps,
  targetName: string,
  repoName: string,
  channelName: string,
): Promise<TargetOutcome | null> {
  const target = deps.targets.find((candidate) => candidate.name === targetName);
  if (target === undefined) throw new LockmasterError('TARGET_NOT_FOUND', `cible inconnue : ${targetName}`);
  const { channel: unlocked } = findChannel(deps, repoName, channelName);
  return deps.locks.run(channelLockKey(unlocked.id), async () => {
    // Relu sous le verrou : la génération actuelle a pu changer pendant l'attente.
    const { repo, channel } = findChannel(deps, repoName, channelName);
    const latest = keptGenerations(deps.db, channel.id)[0];
    if (latest === undefined) return null;
    // Une génération signée par une clé retirée ou remplacée depuis n'est jamais renvoyée : elle est
    // reconstruite (et la publication échoue tant que le dépôt n'a pas de clé active).
    const key = repo.signingKey;
    const signedByActiveKey = key !== null && key.state === 'active' && key.fingerprint === latest.keyFingerprint;
    if (!signedByActiveKey) {
      throw new LockmasterError('PUBLISH_GENERATION_STALE', `génération ${latest.number} signée par une clé inactive`);
    }
    // Construite avant que l'empreinte existe : rien ne prouve que le staging est le sien, ni qu'il est altéré.
    if (latest.filesSha256 === null) {
      throw new LockmasterError('PUBLISH_GENERATION_STALE', `génération ${latest.number} sans empreinte enregistrée`);
    }
    const built = await stagedGeneration(deps, repo, channel, latest.number, key);
    await assertStillPublishable(deps, repo, built, latest.filesSha256);
    const outcome = await pushToTarget(deps, target, built);
    const isNewlyCurrent = outcome.status === 'active' && channel.currentGeneration !== latest.number;
    if (isNewlyCurrent) recordActivation(deps, built);
    return outcome;
  });
}

function findChannel(deps: PublishDeps, repoName: string, channelName: string) {
  const repo = findRepository(deps.db, repoName);
  if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', `dépôt inconnu : ${repoName}`);
  const channel = listChannels(deps.db, repo.id).find((candidate) => candidate.name === channelName);
  if (channel === undefined) {
    throw new LockmasterError('CHANNEL_NOT_FOUND', `canal inconnu : ${repoName}/${channelName}`);
  }
  return { repo, channel };
}

export async function publishChannel(deps: PublishDeps, repoName: string, channelName: string): Promise<PublishResult> {
  if (deps.targets.length === 0) {
    throw new LockmasterError('PUBLISH_NO_TARGET', 'aucune cible de publication configurée');
  }
  const { repo, channel } = findChannel(deps, repoName, channelName);
  return deps.locks.run(channelLockKey(channel.id), async () => {
    const built = await buildGeneration(deps, repo, channel);

    const outcomes: TargetOutcome[] = [];
    for (const target of deps.targets) {
      outcomes.push(await pushToTarget(deps, target, built));
    }

    const switchedSomewhere = outcomes.some((outcome) => outcome.status === 'active');
    if (switchedSomewhere) recordActivation(deps, built);
    await purgeOldGenerations(deps, built);
    return { repoName, suite: channel.name, number: built.number, targets: outcomes };
  });
}
