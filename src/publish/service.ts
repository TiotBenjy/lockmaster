import {
  activateGeneration,
  keptGenerations,
  markTargetFailed,
  setGenerationState,
  targetGenerations,
} from '#db/repos/publication.js';
import { findRepository, listChannels } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import { buildGeneration, generationPaths } from './build.js';
import { channelLockKey, targetLockKey } from './locks.js';
import { errorCode, errorKind, finishOnTarget, pushUntilSwitch } from './push.js';
import { removeStaged, stagedDirectory } from './staging.js';
import type { BuiltGeneration, PublishDeps, PublishResult, TargetOutcome } from './types.js';

// Publication d'un canal (ADR-0003) : une génération construite une fois, puis envoyée sur chaque cible.
// Une cible en échec n'empêche ni les autres ni la suite (son état passe à `failed` avec un code stable) ;
// l'appelant (job `publish`) rejoue tant qu'une cible a échoué. La génération devient l'actuelle du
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
  publicKey: string,
): Promise<TargetOutcome> {
  return deps.locks.run(targetLockKey(target.name), async () => {
    try {
      await pushUntilSwitch(deps, target, built, { repoName: built.repoName, publicKey });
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
    const directory = generationPaths(built.repoName, built.suite, generation.number).directory;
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
    const publicKey = repo.signingKey?.publicKey ?? '';

    const outcomes: TargetOutcome[] = [];
    for (const target of deps.targets) {
      outcomes.push(await pushToTarget(deps, target, built, publicKey));
    }

    const switchedSomewhere = outcomes.some((outcome) => outcome.status === 'active');
    if (switchedSomewhere) recordActivation(deps, built);
    await purgeOldGenerations(deps, built);
    return { repoName, suite: channel.name, number: built.number, targets: outcomes };
  });
}
