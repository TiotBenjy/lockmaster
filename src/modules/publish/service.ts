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
import { purgedGenerationsOnTargets } from '#db/repos/retirement.js';
import { LockmasterError } from '#domain/errors.js';
import { buildGeneration, generationPaths } from './build.js';
import { channelLockKey, targetLockKey } from './locks.js';
import type { PublishedKey } from './publisher.types.js';
import { publisherFor } from './publishers.js';
import { removeUnservedStaging } from './purged-staging.js';
import type { PurgedChannel } from './purged-staging.types.js';
import { errorCode, errorKind, finishOnTarget, pushUntilSwitch } from './push.js';
import { assertLatestGeneration } from './retire-guards.js';
import { readStaged, removeStaged, stagedDirectory, stagedFilesDigest } from './staging.js';
import type { BuiltGeneration, PublishDeps, PublishResult, TargetOutcome } from './types.js';
import { hasElapsed, LATE_RATIO } from './validity.js';

// Publication d'un canal (ADR-0003) : une génération construite une fois, puis envoyée sur chaque cible.
// Une cible en échec n'empêche ni les autres ni la suite (son état passe à `failed` avec un code stable) ;
// le job `publish` met alors en file sa resynchronisation (`resyncTarget`), qui renvoie la même
// génération et est rejouée tant que la cible reste en panne. La génération devient l'actuelle du
// canal dès qu'une cible a basculé. Un seul écrivain par canal, une seule publication à la fois par
// cible : voir locks.ts.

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

function purgedChannelOf(built: BuiltGeneration): PurgedChannel {
  return { publisher: built.publisher, channelId: built.channelId, repoName: built.repoName, channelName: built.suite };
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

/** Génération refusée à la relecture du staging, telle qu'elle est auditée. */
interface RefusedStaging {
  repo: string;
  channel: string;
  number: number;
}

/**
 * Staging falsifié ou corrompu : audité, car le job de resynchronisation finit en succès (il demande une
 * nouvelle publication) et un journal seul passerait inaperçu.
 */
function recordInvalidStaging(deps: PublishDeps, generation: RefusedStaging, error: unknown): void {
  recordRefusedStaging(deps, 'publish.staging.invalid', generation, error);
}

function recordRefusedStaging(
  deps: PublishDeps,
  action: 'publish.staging.invalid' | 'publish.staging.unverifiable',
  generation: RefusedStaging,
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
      action,
      target: `${repo}/${channel}`,
      details: { number, code },
    }),
  );
  deps.logger.warn({ event: action, repo, channel, number, code, ...errorKind(error) });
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

/** Signature fausse pour le publieur (dont la signature RSA d'un index APK), ou clé publique APK illisible. */
const SIGNATURE_REFUSALS = new Set(['PUBLISH_SIGNATURE_INVALID', 'APK_KEY_INVALID']);

function isSignatureRefusal(error: unknown): boolean {
  if (!(error instanceof LockmasterError)) return false;
  return error.code.startsWith('OPENPGP_') || SIGNATURE_REFUSALS.has(error.code);
}

/**
 * Refus d'un staging intact. Signature non vérifiable : horloge reculée ou certificat expiré, pas une
 * falsification. Rien n'est basculé, et le job échoue au lieu de demander une publication : signée à une date
 * fausse, elle irait aussi sur les cibles saines. Le rejeu aboutit une fois la cause corrigée. Tout autre
 * refus vient d'une règle durcie depuis la construction : aucun rejeu n'y changerait rien, il faut reconstruire.
 */
function intactStagingError(deps: PublishDeps, refused: RefusedStaging, error: unknown): LockmasterError {
  const { number } = refused;
  if (isSignatureRefusal(error)) {
    recordRefusedStaging(deps, 'publish.staging.unverifiable', refused, error);
    return new LockmasterError(
      'PUBLISH_SIGNATURE_UNVERIFIABLE',
      `génération ${number} intacte mais signature non vérifiable : contrôler l'horloge et la clé du dépôt`,
    );
  }
  const code = errorCode(error, 'PUBLISH_VERIFICATION_FAILED');
  deps.logger.warn({ event: 'publish.staging.outdated', ...refused, code, ...errorKind(error) });
  return new LockmasterError('PUBLISH_GENERATION_STALE', `génération ${number} refusée par les règles actuelles`);
}

/**
 * Une génération relue en staging est revérifiée avant d'être basculée (G3) : fichiers identiques à ceux
 * construits (empreinte enregistrée, sinon PUBLISH_STAGING_INVALID), signatures valides avec la clé du dépôt
 * (sinon PUBLISH_SIGNATURE_UNVERIFIABLE), index conformes aux règles actuelles et péremption éventuelle
 * (`Valid-Until`) assez loin pour que les clients ne la refusent pas aussitôt (sinon PUBLISH_GENERATION_STALE).
 */
async function assertStillPublishable(
  deps: PublishDeps,
  repo: RepositoryRecord,
  built: BuiltGeneration,
  recorded: { createdAt: number; filesSha256: string },
): Promise<void> {
  const now = deps.clock.now();
  const generation = { repo, channel: built.suite, number: built.number };
  const refused = { repo: built.repoName, channel: built.suite, number: built.number };
  const verifySignatures = () => built.publisher.verifySignatures(built.files, built.key.publicKey, now, generation);
  const isIntact = stagedFilesDigest(built.files) === recorded.filesSha256;
  if (!isIntact) {
    recordInvalidStaging(deps, refused, await alterationCause(verifySignatures));
    throw new LockmasterError('PUBLISH_STAGING_INVALID', `génération ${built.number} invalide en staging : republier`);
  }
  try {
    await verifySignatures();
  } catch (error) {
    throw intactStagingError(deps, refused, error);
  }
  const expiresAt = built.publisher.expiresAt(built.files);
  if (expiresAt === null) return;
  // Une part de la validité, pas une durée fixe : avec la plus courte (un jour), une génération fraîche serait
  // déjà périmée, et chaque resynchronisation d'une cible en panne redemanderait une publication, sans fin.
  const validity = { createdAt: recorded.createdAt, expiresAt: expiresAt.getTime() };
  if (hasElapsed(validity, LATE_RATIO, now.getTime())) {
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
    assertLatestGeneration(deps.db, channel.id, latest.number);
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
    const recorded = { createdAt: latest.createdAt, filesSha256: latest.filesSha256 };
    await assertStillPublishable(deps, repo, built, recorded);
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
    await removeUnservedStaging(deps, purgedChannelOf(built), purgedGenerationsOnTargets(deps.db, built.channelId));
    return { repoName, suite: channel.name, number: built.number, targets: outcomes };
  });
}
