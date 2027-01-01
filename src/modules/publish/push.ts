import {
  abandonedGenerations,
  activeGenerationsOnTarget,
  deleteTargetFile,
  hasServedGeneration,
  markTargetActive,
  markTargetPushing,
  markTargetRemoved,
  publicRepositoryNames,
  recordTargetFile,
  referencedPackagePaths,
  targetFilesUnder,
  targetGenerations,
} from '#db/repos/publication.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { assertGenerationNotPurged } from './retire-guards.js';
import type { PublishTarget } from './targets/types.js';
import type { BuiltGeneration, PublishDeps } from './types.js';

// Étapes 2 à 4 et 6 du protocole d'ADR-0003, pour une cible. Jusqu'à la bascule (pushUntilSwitch) :
// envoyer les fichiers de paquets manquants (jamais d'écrasement, hash revérifié pendant l'envoi :
// SEC-25), la génération, les clés publiques et la zone privée, puis basculer les liens. Une erreur à ce
// stade laisse active la génération précédente, même si une partie des liens a basculé (switchLinks), et
// rien n'est ramassé. Après la bascule de tous les liens (finishOnTarget) : écrire l'état
// de la cible et ramasser ; une erreur y est journalisée et reprise à la publication suivante, sans
// changer l'état de la génération, qui est servie. L'appelant tient le verrou de la cible.

const encoder = new TextEncoder();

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

async function sameGenerationOnTarget(target: PublishTarget, built: BuiltGeneration): Promise<boolean> {
  for (const [name, expected] of built.files) {
    const onTarget = await target.readPublic(`${built.directory}/${name}`);
    if (onTarget === null || Buffer.compare(onTarget, expected) !== 0) return false;
  }
  return true;
}

/**
 * Envoie la génération. Si elle est déjà sur la cible (rejeu après un envoi interrompu avant la
 * bascule), elle n'est acceptée que si chacun de ses fichiers est celui de la génération construite.
 */
async function sendGeneration(target: PublishTarget, built: BuiltGeneration): Promise<void> {
  try {
    await target.putGeneration(built.directory, built.files);
  } catch (error) {
    if (!(error instanceof LockmasterError) || error.code !== 'TARGET_GENERATION_EXISTS') throw error;
    if (!(await sameGenerationOnTarget(target, built))) {
      throw new LockmasterError('TARGET_DRIFT', `génération différente déjà présente : ${built.directory}`);
    }
  }
}

async function sendKeys(target: PublishTarget, built: BuiltGeneration): Promise<void> {
  const files = await built.publisher.keyFiles(built.repoName, built.key);
  for (const [path, data] of files) await target.writePublic(path, data);
}

/** Zone privée complète : un marqueur vide par dépôt public (les htpasswd arrivent en M6). */
export function privateFiles(deps: Pick<PublishDeps, 'db'>): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  for (const name of publicRepositoryNames(deps.db)) files.set(`public-repos/${name}`, new Uint8Array());
  return files;
}

/** `.lockmaster-target.json` : identité de la cible et génération active de chaque canal. */
export function targetState(deps: Pick<PublishDeps, 'db'>, target: Pick<PublishTarget, 'name'>): Uint8Array {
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

/** Suppression sur la cible, enregistrée avec son entrée d'audit dans la même transaction. */
function recordCollect(deps: PublishDeps, target: PublishTarget, subject: string, change: (t: Tx) => void): void {
  const at = deps.clock.now().getTime();
  deps.transaction((t) => {
    change(t);
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.target.collect',
      target: subject,
      details: { target: target.name },
    });
  });
}

/**
 * Générations à retirer : celles qui n'ont jamais basculé, et celles au-delà des K plus récentes servies.
 * Jamais celle que les liens désignent : elle n'est pas toujours parmi les plus récentes (les suivantes ont
 * pu être purgées par un retrait, et la resynchronisation reprend la dernière utilisable).
 */
function generationsToRemove(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): number[] {
  const abandoned = abandonedGenerations(deps.db, target.name, built.channelId, built.number);
  const served = targetGenerations(deps.db, target.name, built.channelId).filter(
    (generation) => generation.state === 'active' || generation.state === 'superseded',
  );
  const beyondKept = served.slice(deps.generationsKept).map((generation) => generation.number);
  return [...abandoned, ...beyondKept].filter((number) => number !== built.number);
}

async function collectGenerations(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  for (const number of generationsToRemove(deps, target, built)) {
    const directory = built.publisher.generationDirectory(built.repoName, built.suite, number);
    await target.remove([directory]);
    recordCollect(deps, target, directory, (t) => markTargetRemoved(t, target.name, built.channelId, number));
  }
}

/** Supprime les fichiers de paquets du dépôt qu'aucune génération gardée ni aucun snapshot ne référence. */
async function collectPackages(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  const referenced = referencedPackagePaths(deps.db, target.name);
  const unreferenced = targetFilesUnder(deps.db, target.name, built.publisher.packagePrefix(built.repoName)).filter(
    (file) => !referenced.has(file.path),
  );
  for (const file of unreferenced) {
    await target.remove([file.path]);
    recordCollect(deps, target, file.path, (t) => deleteTargetFile(t, target.name, file.path));
  }
}

/**
 * Bascule les liens l'un après l'autre, chacun de façon atomique. Une panne au milieu laisse les suivants
 * sur l'ancienne génération : l'erreur remonte, la génération passe à `failed` et l'ancienne reste
 * `active`. Ces deux états interdisent le ramassage de l'une et de l'autre (et de leurs paquets) jusqu'à ce
 * qu'une publication ou une resynchronisation ait basculé TOUS les liens. Avant chaque lien, la génération
 * est relue : jamais de bascule vers une génération purgée par un retrait (retire-guards.ts).
 */
async function switchLinks(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  for (const link of built.links) {
    assertGenerationNotPurged(deps.db, built.channelId, built.number);
    await target.switchLink(link.path, link.target);
  }
}

export async function pushUntilSwitch(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  assertGenerationNotPurged(deps.db, built.channelId, built.number);
  // Une cible déjà servie a ses zones : les recréer écrirait le dépôt sous le point de montage d'un volume absent.
  await target.prepare({ zonesMustExist: hasServedGeneration(deps.db, target.name) });
  const startedAt = deps.clock.now().getTime();
  deps.transaction((t) => markTargetPushing(t, target.name, built.channelId, built.number, startedAt));

  await sendPackages(deps, target, built);
  await sendGeneration(target, built);
  await sendKeys(target, built);
  await target.writePrivate(privateFiles(deps));
  await switchLinks(deps, target, built);
  // Limite connue : si cette transaction locale échouait après la bascule, la génération servie serait
  // notée `failed`. Sans danger : elle reste référencée, puis est ramassée à la bascule suivante.
  recordSwitch(deps, target, built);
}

/** Rend un code stable pour les journaux : jamais le message, qui peut contenir un chemin système. */
export function errorCode(error: unknown, fallback: string): string {
  if (error instanceof LockmasterError) return error.code;
  return fallback;
}

/** Nom et code errno d'une erreur inattendue, sans son message. */
export function errorKind(error: unknown): { name: string; errno?: string } {
  if (!(error instanceof Error)) return { name: typeof error };
  const errno = (error as NodeJS.ErrnoException).code;
  if (typeof errno === 'string') return { name: error.name, errno };
  return { name: error.name };
}

export async function finishOnTarget(deps: PublishDeps, target: PublishTarget, built: BuiltGeneration): Promise<void> {
  try {
    await target.writeState(targetState(deps, target));
    await collectGenerations(deps, target, built);
    await collectPackages(deps, target, built);
  } catch (error) {
    deps.logger.warn({
      event: 'publish.target.cleanup_failed',
      target: target.name,
      repo: built.repoName,
      number: built.number,
      code: errorCode(error, 'TARGET_UNAVAILABLE'),
      ...errorKind(error),
    });
  }
}
