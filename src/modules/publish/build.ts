import { verifyClearsigned, verifyDetached } from '#crypto/openpgp.js';
import {
  generationPackages,
  insertGeneration,
  keptGenerations,
  lastGenerationNumber,
  poolPathConflicts,
  publishablePackages,
} from '#db/repos/publication.js';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { ChannelRecord, RepositoryRecord } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import { buildAptGeneration } from './apt/generation.js';
import { assertEntriesStillPublishable } from './retire-guards.js';
import { removeStaged, stagedDirectory, writeStaged } from './staging.js';
import type { BuiltGeneration, PublishDeps } from './types.js';

// Étape 1 du protocole d'ADR-0003 : construire la génération N+1 d'un canal depuis la base, la faire
// signer, VÉRIFIER les signatures avec la clé publique du dépôt (G3 : jamais de bascule sur une
// signature non vérifiée), l'écrire en staging, puis l'enregistrer en base avec son entrée d'audit.

const DAY_MS = 86_400_000;

/** Numéro sur 6 chiffres, pour que l'ordre alphabétique des dossiers soit celui des générations. */
export function generationName(number: number): string {
  return String(number).padStart(6, '0');
}

export function generationPaths(repoName: string, suite: string, number: number) {
  const name = generationName(number);
  return {
    directory: `apt/${repoName}/_gen/${suite}/${name}`,
    link: `apt/${repoName}/dists/${suite}`,
    linkTarget: `../_gen/${suite}/${name}`,
  };
}

function activeKey(repo: RepositoryRecord) {
  const key = repo.signingKey;
  if (key === null || key.state !== 'active') {
    throw new LockmasterError('PUBLISH_KEY_UNAVAILABLE', `dépôt ${repo.name} sans clé de signature active`);
  }
  return key;
}

/** Paquets des K-1 générations précédentes conservées, dont les index restent en by-hash. */
function previousPackages(deps: PublishDeps, channelId: string): PublishablePackage[][] {
  const previous = keptGenerations(deps.db, channelId).slice(0, deps.generationsKept - 1);
  return previous.map((generation) => generationPackages(deps.db, channelId, generation.number));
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

/** Le texte signé rendu par la vérification doit être exactement le Release construit. */
export async function verifySignatures(
  publicKey: string,
  release: string,
  signature: { inRelease: string; releaseGpg: string },
  now: Date,
): Promise<void> {
  const signedText = await verifyClearsigned(publicKey, signature.inRelease, now);
  if (signedText !== release) {
    throw new LockmasterError('PUBLISH_SIGNATURE_INVALID', 'InRelease ne signe pas le Release construit');
  }
  await verifyDetached(publicKey, new TextEncoder().encode(release), signature.releaseGpg, now);
}

export async function buildGeneration(
  deps: PublishDeps,
  repo: RepositoryRecord,
  channel: ChannelRecord,
): Promise<BuiltGeneration> {
  if (repo.format !== 'deb') {
    throw new LockmasterError('PUBLISH_FORMAT_UNSUPPORTED', `format ${repo.format} publié à partir de M5`);
  }
  const key = activeKey(repo);
  const now = deps.clock.now();
  const number = lastGenerationNumber(deps.db, channel.id) + 1;
  const packages = publishablePackages(deps.db, channel.id);

  const content = buildAptGeneration({
    repo: {
      name: repo.name,
      codename: repo.codename,
      components: repo.components,
      archs: repo.archs,
      originLabel: repo.originLabel,
    },
    suite: channel.name,
    packages,
    previous: previousPackages(deps, channel.id),
    date: now,
    validUntil: new Date(now.getTime() + deps.validUntilDays * DAY_MS),
  });

  assertNoPathCollision(deps, repo.id, content.entries);
  const context = { repo: repo.name, channel: channel.name, generation: number };
  const signature = await deps.signer.signAptRelease(key.id, content.release, context);
  // Vérifiée à l'heure qui suit la signature : OpenPGP refuse une signature postérieure à la date de
  // vérification, et l'aller-retour vers le signataire peut franchir une seconde.
  await verifySignatures(key.publicKey, content.release, signature, deps.clock.now());

  const files = new Map(content.files);
  files.set('InRelease', new TextEncoder().encode(signature.inRelease));
  files.set('Release.gpg', new TextEncoder().encode(signature.releaseGpg));

  const paths = generationPaths(repo.name, channel.name, number);
  const staged = stagedDirectory(deps.stagingDir, paths.directory);
  // La base ne connaît pas la génération N : un dossier N en staging vient d'une construction interrompue.
  await removeStaged(staged);
  await writeStaged(staged, files);

  try {
    recordBuild(deps, { repo, channel, number, now, keyFingerprint: key.fingerprint, content });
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
}

/** Génération et entrée d'audit dans la même transaction (invariant 9). */
function recordBuild(deps: PublishDeps, build: BuildRecord): void {
  const { repo, channel, number, now, keyFingerprint, content } = build;
  // Paquets réellement publiés (après le filtre d'architecture de la génération).
  const packageCount = content.entries.length;
  deps.transaction((t) => {
    assertEntriesStillPublishable(t, channel.id, content.entries);
    insertGeneration(t, {
      channelId: channel.id,
      number,
      createdAt: now.getTime(),
      keyFingerprint,
      packageCount,
      manifestSha256: content.manifestSha256,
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
