import {
  generationIdentities,
  generationPackages,
  insertGeneration,
  keptGenerations,
  lastGenerationNumber,
  poolPathConflicts,
  publishableIdentities,
  publishablePackages,
} from '#db/repos/publication.js';
import type { ChannelRecord, RepositoryRecord } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import type {
  ChannelPublisher,
  ContentRequest,
  GenerationContent,
  GenerationRef,
  PublishedFormat,
  PublishedKey,
} from './publisher.types.js';
import { builderFor } from './publishers.js';
import { assertEntriesStillPublishable } from './retire-guards.js';
import { removeStaged, stagedDirectory, stagedFilesDigest, writeStaged } from './staging.js';
import type { BuiltGeneration, PublishDeps } from './types.js';

// Étape 1 du protocole d'ADR-0003 : construire la génération N+1 d'un canal depuis la base, la faire
// signer, VÉRIFIER les signatures avec la clé publique du dépôt (G3 : jamais de bascule sur une
// signature non vérifiée), l'écrire en staging, puis l'enregistrer en base avec son entrée d'audit.

const DAY_MS = 86_400_000;

/** Emplacement d'une génération sur une cible, relatif à public/. */
export function generationPaths(publisher: PublishedFormat, generation: GenerationRef) {
  const { repo, channel, number } = generation;
  return {
    directory: publisher.generationDirectory(repo.name, channel, number),
    links: publisher.links(generation),
  };
}

function activeKey(repo: RepositoryRecord) {
  const key = repo.signingKey;
  if (key === null || key.state !== 'active') {
    throw new LockmasterError('PUBLISH_KEY_UNAVAILABLE', `dépôt ${repo.name} sans clé de signature active`);
  }
  return key;
}

/** Index de la génération, et ceux des K-1 précédentes conservées, que des clients lisent peut-être encore. */
function buildContent(
  { db, generationsKept }: PublishDeps,
  publisher: ChannelPublisher,
  channelId: string,
  common: Pick<ContentRequest, 'generation' | 'date' | 'validUntil'>,
): Promise<GenerationContent> {
  const previousNumbers = () =>
    keptGenerations(db, channelId)
      .slice(0, generationsKept - 1)
      .map(({ number }) => number);
  if (publisher.buildFromIdentities !== undefined) {
    return publisher.buildFromIdentities({
      ...common,
      packages: publishableIdentities(db, channelId),
      previousPackages: () => previousNumbers().map((number) => generationIdentities(db, channelId, number)),
    });
  }
  return publisher.buildContent({
    ...common,
    packages: publishablePackages(db, channelId),
    previousPackages: () => previousNumbers().map((number) => generationPackages(db, channelId, number)),
  });
}

/**
 * Refuse, avant toute signature, deux paquets qui auraient le même chemin de pool : dans la génération
 * (versions qui ne diffèrent que par l'epoch, que le nom de fichier Debian omet), ou avec un autre
 * contenu dans une génération non purgée du dépôt (le fichier publié ne serait jamais remplacé).
 */
function assertNoPathCollision(
  deps: PublishDeps,
  repoId: string,
  entries: readonly { path: string; artifact: string }[],
): void {
  const seen = new Set<string>();
  for (const entry of entries) {
    if (seen.has(entry.path)) {
      throw new LockmasterError('PUBLISH_PATH_COLLISION', `deux paquets du canal ont le chemin ${entry.path}`);
    }
    seen.add(entry.path);
  }
  const conflicts = poolPathConflicts(deps.db, repoId, entries);
  if (conflicts.length > 0) {
    throw new LockmasterError('PUBLISH_PATH_COLLISION', `chemin déjà publié avec un autre contenu : ${conflicts[0]}`);
  }
}

/** Fichiers de la génération, signatures comprises et déjà vérifiées avec la clé publique du dépôt (G3). */
async function signAndVerify(
  deps: PublishDeps,
  publisher: PublishedFormat,
  generation: GenerationRef,
  key: PublishedKey,
  content: ReadonlyMap<string, Uint8Array>,
): Promise<Map<string, Uint8Array>> {
  const signed = await publisher.sign({ generation, keyId: key.id, files: content, signer: deps.signer });
  const files = new Map([...content, ...signed]);
  // Vérifiée à l'heure qui suit la signature : OpenPGP refuse une signature postérieure à la date de
  // vérification, et l'aller-retour vers le signataire peut franchir une seconde.
  await publisher.verifySignatures(files, key.publicKey, deps.clock.now(), generation);
  return files;
}

/** Ce qui n'empêche pas de publier, mais que l'administrateur doit pouvoir expliquer. */
function logIndexWarnings(deps: PublishDeps, repo: string, channel: string, content: GenerationContent): void {
  for (const { packageId, fields } of content.omissions ?? []) {
    deps.logger.warn({ event: 'publish.index.fields_omitted', repo, channel, packageId, fields });
  }
  for (const { arch, resolutionCost, threshold } of content.slowIndexes ?? []) {
    deps.logger.warn({ event: 'publish.index.slow_for_clients', repo, channel, arch, resolutionCost, threshold });
  }
  for (const { arch, packageId } of content.abandonedIndexes ?? []) {
    deps.logger.warn({ event: 'publish.index.previous_abandoned', repo, channel, arch, packageId });
  }
}

export async function buildGeneration(
  deps: PublishDeps,
  repo: RepositoryRecord,
  channel: ChannelRecord,
): Promise<BuiltGeneration> {
  const publisher = builderFor(deps, repo.format);
  const key = activeKey(repo);
  const now = deps.clock.now();
  const number = lastGenerationNumber(deps.db, channel.id) + 1;
  const generation = { repo, channel: channel.name, number };

  const validUntil = new Date(now.getTime() + deps.validUntilDays * DAY_MS);
  const content = await buildContent(deps, publisher, channel.id, { generation, date: now, validUntil });

  assertNoPathCollision(deps, repo.id, content.entries);
  logIndexWarnings(deps, repo.name, channel.name, content);
  const files = await signAndVerify(deps, publisher, generation, key, content.files);

  const paths = generationPaths(publisher, generation);
  const staged = stagedDirectory(deps.stagingDir, paths.directory);
  // La base ne connaît pas la génération N : un dossier N en staging vient d'une construction interrompue.
  await removeStaged(staged);
  await writeStaged(staged, files);

  try {
    recordBuild(deps, { repo, channel, number, now, keyFingerprint: key.fingerprint, content, files });
  } catch (error) {
    await removeStaged(staged);
    throw error;
  }
  deps.logger.info({ event: 'publish.generation.built', repo: repo.name, channel: channel.name, number });

  return {
    repoName: repo.name,
    channelId: channel.id,
    suite: channel.name,
    number,
    publisher,
    key,
    ...paths,
    files,
    entries: content.entries,
  };
}

interface BuildRecord {
  repo: RepositoryRecord;
  channel: ChannelRecord;
  number: number;
  now: Date;
  keyFingerprint: string;
  content: { manifestSha256: string; entries: readonly { path: string; artifact: string }[] };
  /** Fichiers de la génération, signatures comprises, tels qu'écrits en staging. */
  files: ReadonlyMap<string, Uint8Array>;
}

/** Génération et entrée d'audit dans la même transaction (invariant 9). */
function recordBuild(deps: PublishDeps, build: BuildRecord): void {
  const { repo, channel, number, now, keyFingerprint, content, files } = build;
  // Paquets réellement publiés (après le filtre d'architecture de la génération).
  const packageCount = content.entries.length;
  const filesSha256 = stagedFilesDigest(files);
  deps.transaction((t) => {
    assertEntriesStillPublishable(t, channel.id, content.entries);
    insertGeneration(t, {
      channelId: channel.id,
      number,
      createdAt: now.getTime(),
      keyFingerprint,
      packageCount,
      manifestSha256: content.manifestSha256,
      filesSha256,
      entries: content.entries,
    });
    deps.recorder.record(t, {
      at: now.getTime(),
      actor: deps.actor,
      ip: null,
      action: 'publish.generation.build',
      target: `${repo.name}/${channel.name}`,
      details: { number, packages: packageCount, manifest: content.manifestSha256, key: keyFingerprint },
    });
  });
}
