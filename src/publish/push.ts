import { publicKeyBinary } from '#crypto/openpgp.js';
import {
  activeGenerationsOnTarget,
  deleteTargetFile,
  markTargetActive,
  markTargetPushing,
  markTargetRemoved,
  publicRepositoryNames,
  recordTargetFile,
  referencedPackagePaths,
  targetFilesUnder,
  targetGenerations,
} from '#db/repos/publication.js';
import { LockmasterError } from '#domain/errors.js';
import { generationPaths } from './build.js';
import type { PublishTarget } from './targets/types.js';
import type { BuiltGeneration, PublishDeps, RepositoryKeys } from './types.js';

// Étapes 2 à 4 et 6 du protocole d'ADR-0003, pour une cible : envoyer les fichiers de paquets
// manquants (jamais d'écrasement, hash revérifié pendant l'envoi : SEC-25), envoyer la génération,
// mettre à jour les clés publiques et la zone privée, basculer le lien, écrire l'état de la cible,
// puis ramasser au-delà des K générations conservées. L'état de chaque étape est enregistré en base.

const encoder = new TextEncoder();

/** Trousseau d'un dépôt sous keys/ : un fichier par dépôt (SEC-05 : une clé ne vaut que pour son dépôt). */
export function keyringPaths(repoName: string) {
  const base = `keys/lockmaster-${repoName}-archive-keyring`;
  return { binary: `${base}.gpg`, armored: `${base}.asc` };
}

async function sendPackages(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  for (const entry of built.entries) {
    await target.putPackage({
      path: entry.path,
      sha256: entry.artifact,
      size: entry.size,
      open: () => deps.blobs.read(entry.artifact),
    });
    const at = deps.clock.now().getTime();
    deps.transaction((t) => recordTargetFile(t, target.name, entry.path, entry.artifact, at));
  }
}

/**
 * Envoie la génération. Si elle est déjà sur la cible (rejeu après un envoi interrompu avant la
 * bascule), elle n'est acceptée que si son InRelease est celui de la génération construite.
 */
async function sendGeneration(target: PublishTarget, built: BuiltGeneration): Promise<void> {
  try {
    await target.putGeneration(built.directory, built.files);
  } catch (error) {
    if (!(error instanceof LockmasterError) || error.code !== 'TARGET_GENERATION_EXISTS') throw error;
    const onTarget = await target.readPublic(`${built.directory}/InRelease`);
    const expected = built.files.get('InRelease');
    if (onTarget === null || expected === undefined || Buffer.compare(onTarget, expected) !== 0) {
      throw new LockmasterError('TARGET_DRIFT', `génération différente déjà présente : ${built.directory}`);
    }
  }
}

async function sendKeys(target: PublishTarget, keys: RepositoryKeys): Promise<void> {
  const paths = keyringPaths(keys.repoName);
  await target.writePublic(paths.binary, await publicKeyBinary(keys.publicKey));
  await target.writePublic(paths.armored, encoder.encode(keys.publicKey));
}

/** Zone privée complète : un marqueur vide par dépôt public (les htpasswd arrivent en M6). */
function privateFiles(deps: PublishDeps): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  for (const name of publicRepositoryNames(deps.db)) files.set(`public-repos/${name}`, new Uint8Array());
  return files;
}

/** `.lockmaster-target.json` : identité de la cible et génération active de chaque canal. */
function targetState(deps: PublishDeps, target: PublishTarget): Uint8Array {
  const generations: Record<string, number> = {};
  for (const active of activeGenerationsOnTarget(deps.db, target.name)) {
    generations[`${active.repo}/${active.suite}`] = active.number;
  }
  return encoder.encode(`${JSON.stringify({ format: 1, target: target.name, generations }, null, 2)}\n`);
}

function recordSwitch(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): void {
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    markTargetActive(t, target.name, built.channelId, built.number, at);
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.target.switch',
      target: `${built.repoName}/${built.suite}`,
      details: { target: target.name, number: built.number },
    });
  });
}

/** Supprime de la cible les générations au-delà des K plus récentes encore présentes. */
async function collectGenerations(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  const present = targetGenerations(deps.db, target.name, built.channelId).filter(
    (generation) => generation.state === 'active' || generation.state === 'superseded',
  );
  const beyondKept = present.slice(deps.generationsKept);
  for (const generation of beyondKept) {
    await target.remove([generationPaths(built.repoName, built.suite, generation.number).directory]);
    deps.transaction((t) => markTargetRemoved(t, target.name, built.channelId, generation.number));
  }
}

/** Supprime les fichiers de paquets du dépôt qu'aucune génération gardée ni aucun snapshot ne référence. */
async function collectPackages(deps: PublishDeps, target: PublishTarget, repoName: string): Promise<void> {
  const referenced = referencedPackagePaths(deps.db, target.name);
  const unreferenced = targetFilesUnder(deps.db, target.name, `apt/${repoName}/pool/`).filter(
    (file) => !referenced.has(file.path),
  );
  for (const file of unreferenced) {
    await target.remove([file.path]);
    deps.transaction((t) => deleteTargetFile(t, target.name, file.path));
  }
}

export async function pushGeneration(
  deps: PublishDeps,
  target: PublishTarget,
  built: BuiltGeneration,
  keys: RepositoryKeys,
): Promise<void> {
  await target.prepare();
  const startedAt = deps.clock.now().getTime();
  deps.transaction((t) => markTargetPushing(t, target.name, built.channelId, built.number, startedAt));

  await sendPackages(deps, target, built);
  await sendGeneration(target, built);
  await sendKeys(target, keys);
  await target.writePrivate(privateFiles(deps));
  await target.switchLink(built.link, built.linkTarget);
  recordSwitch(deps, target, built);
  await target.writeState(targetState(deps, target));

  await collectGenerations(deps, target, built);
  await collectPackages(deps, target, built.repoName);
}
