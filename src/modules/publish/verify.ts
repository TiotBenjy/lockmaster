import { activeGenerationsOnTarget, recordVerification, unfinishedGenerationsOnTarget } from '#db/repos/publication.js';
import type { ActiveTargetGeneration } from '#db/repos/publication.types.js';
import { findRepository } from '#db/repos/repositories.js';
import { LockmasterError } from '#domain/errors.js';
import { generationPaths } from './build.js';
import { SERVED_ROOTS } from './layout.js';
import type { GenerationLink, ServedFile } from './publisher.types.js';
import { publisherFor } from './publishers.js';
import { errorCode, privateFiles, targetState } from './push.js';
import { readStagedFile, stagedDirectory } from './staging.js';
import type { InventoryEntry, PublishTarget } from './targets/types.js';
import type { TargetCheck, TargetEndpoint, TargetProblem, VerifyDeps } from './verify.types.js';

// Vérification d'une cible (ADR-0003 étape 5, docs/06 §3) : l'application est le seul écrivain de la
// cible, donc tout écart avec la base est une dérive (cible modifiée, restaurée ou falsifiée). Contrôles :
// fichier d'état, liens de génération (`dists/<suite>` pour APT), liens ou fichiers spéciaux que l'application n'a pas créés (un
// lien de public/ vers private/htpasswd serait servi par nginx), zone privée, et fichiers signés
// (InRelease pour APT) servis par nginx, comparés à ceux relus en staging. Lecture seule : la réparation passe par une
// resynchronisation (job `publish.resync`).

/** Au-delà, les écarts du même type ne sont plus détaillés (journal et audit bornés). */
const MAX_REPORTED = 20;
const MAX_PATH_LENGTH = 256;

/** Chemin lu sur la cible, rendu affichable : il peut venir d'un tiers qui a écrit sur la cible. */
function printable(path: string): string {
  return path.slice(0, MAX_PATH_LENGTH).replace(/[^A-Za-z0-9._/+-]/g, '?');
}

function sameBytes(left: Uint8Array | null, right: Uint8Array): boolean {
  return left !== null && Buffer.from(left).equals(Buffer.from(right));
}

function sameFiles(actual: ReadonlyMap<string, Uint8Array>, expected: ReadonlyMap<string, Uint8Array>): boolean {
  if (actual.size !== expected.size) return false;
  for (const [path, data] of expected) {
    if (!sameBytes(actual.get(path) ?? null, data)) return false;
  }
  return true;
}

/** Génération d'un canal sur la cible, avec ce que son publieur en dit. */
interface TargetPublication {
  generation: ActiveTargetGeneration;
  directory: string;
  links: GenerationLink[];
  servedFiles: ServedFile[];
}

function describePublications(deps: VerifyDeps, generations: readonly ActiveTargetGeneration[]): TargetPublication[] {
  return generations.map((generation) => {
    const repo = findRepository(deps.db, generation.repo);
    if (repo === undefined) throw new LockmasterError('REPO_NOT_FOUND', `dépôt inconnu : ${generation.repo}`);
    const publisher = publisherFor(deps.publishers, repo.format);
    const ref = { repo, channel: generation.suite, number: generation.number };
    return { generation, ...generationPaths(publisher, ref), servedFiles: publisher.servedFiles(ref) };
  });
}

/** Liens, avec leur cible, qu'une bascule commencée et pas encore terminée a pu poser. */
function linksInProgress(unfinished: readonly TargetPublication[]): Set<string> {
  const links = unfinished.flatMap((publication) => publication.links);
  return new Set(links.map((link) => linkKey(link.path, link.target)));
}

/** Aucun chemin publié ne contient d'espace : la clé n'est pas ambiguë. */
function linkKey(path: string, target: string | undefined): string {
  return `${path} ${target}`;
}

/**
 * Lecture sur la cible, ou null si un lien, un fichier ou un dossier a pris la place de ce qui est attendu :
 * la cible refuse alors de lire ce chemin (TARGET_DRIFT). L'écart est signalé sans interrompre les autres contrôles.
 */
async function readUnlessReplaced<T>(read: () => Promise<T>): Promise<{ value: T } | null> {
  try {
    return { value: await read() };
  } catch (error) {
    const isReplaced = error instanceof LockmasterError && error.code === 'TARGET_DRIFT';
    if (isReplaced) return null;
    throw error;
  }
}

/** Entrées de chaque racine servie ; null pour une racine remplacée par un lien ou un fichier. */
async function readServedRoots(target: PublishTarget): Promise<Map<string, InventoryEntry[] | null>> {
  const roots = new Map<string, InventoryEntry[] | null>();
  for (const root of SERVED_ROOTS) {
    // Une racine absente (format jamais publié sur cette cible) donne un inventaire vide.
    const inventory = await readUnlessReplaced(() => target.inventory(root));
    roots.set(root, inventory?.value ?? null);
  }
  return roots;
}

/** Écart d'un lien de génération active, ou null s'il est conforme. */
async function checkActiveLink(target: PublishTarget, link: GenerationLink): Promise<TargetProblem | null> {
  const current = await readUnlessReplaced(() => target.readLink(link.path));
  if (current === null) return { kind: 'unexpected-entry', path: link.path };
  return current.value === link.target ? null : { kind: 'link', path: link.path };
}

async function checkLinks(
  target: PublishTarget,
  actives: readonly TargetPublication[],
  unfinished: readonly TargetPublication[],
): Promise<TargetProblem[]> {
  const inProgress = linksInProgress(unfinished);
  const problems: TargetProblem[] = [];
  const expectedLinks = new Set<string>();
  const roots = await readServedRoots(target);
  for (const link of actives.flatMap((active) => active.links)) {
    expectedLinks.add(link.path);
    const root = link.path.split('/')[0] ?? '';
    // Racine remplacée : signalée une fois ci-dessous, pas une fois par lien.
    if (roots.get(root) === null) continue;
    const problem = await checkActiveLink(target, link);
    if (problem !== null) problems.push(problem);
  }
  for (const [root, entries] of roots) {
    if (entries === null) {
      problems.push({ kind: 'unexpected-entry', path: root });
      continue;
    }
    for (const entry of entries) {
      const isKnownLink = expectedLinks.has(entry.path) || inProgress.has(linkKey(entry.path, entry.linkTarget));
      const isUnexpectedLink = entry.kind === 'link' && !isKnownLink;
      if (isUnexpectedLink || entry.kind === 'other') {
        problems.push({ kind: 'unexpected-entry', path: printable(entry.path) });
      }
    }
  }
  return problems;
}

/** Contrôles sur la cible elle-même : état, liens, entrées inattendues, zone privée. */
async function checkTargetFiles(
  deps: VerifyDeps,
  target: PublishTarget,
  actives: readonly TargetPublication[],
  unfinished: readonly TargetPublication[],
): Promise<TargetProblem[]> {
  const problems: TargetProblem[] = [];
  const state = await readUnlessReplaced(() => target.readState());
  if (state === null || !sameBytes(state.value, targetState(deps, target))) {
    problems.push({ kind: 'state', path: '.lockmaster-target.json' });
  }
  problems.push(...(await checkLinks(target, actives, unfinished)));
  const actualPrivate = await readUnlessReplaced(() => target.readPrivate());
  if (actualPrivate === null || !sameFiles(actualPrivate.value, privateFiles(deps))) {
    problems.push({ kind: 'private', path: null });
  }
  return problems;
}

function servedUrl(publicUrl: string, publicPath: string): string {
  const base = publicUrl.endsWith('/') ? publicUrl : `${publicUrl}/`;
  return new URL(publicPath, base).toString();
}

/** Compare un fichier signé servi par nginx avec celui du staging ; rend vrai s'ils sont identiques. */
async function isServed(
  deps: VerifyDeps,
  endpoint: TargetEndpoint,
  directory: string,
  served: ServedFile,
  signal?: AbortSignal,
): Promise<boolean> {
  const expected = await readStagedFile(stagedDirectory(deps.stagingDir, directory), served.file);
  if (expected === null) return false;
  const received = await deps.probe.get(servedUrl(endpoint.publicUrl, served.publicPath), signal);
  return sameBytes(received, expected);
}

async function checkHttp(
  deps: VerifyDeps,
  endpoint: TargetEndpoint,
  actives: readonly TargetPublication[],
  signal?: AbortSignal,
): Promise<{ problems: TargetProblem[]; verified: number }> {
  const problems: TargetProblem[] = [];
  let verified = 0;
  for (const { generation, directory, servedFiles } of actives) {
    const missing: TargetProblem[] = [];
    for (const served of servedFiles) {
      const isIdentical = await isServed(deps, endpoint, directory, served, signal);
      if (!isIdentical) missing.push({ kind: 'http', path: served.publicPath });
    }
    problems.push(...missing);
    if (missing.length > 0) continue;
    const at = deps.clock.now().getTime();
    deps.transaction((t) => recordVerification(t, endpoint.name, generation.channelId, generation.number, at));
    verified++;
  }
  return { problems, verified };
}

function report(deps: VerifyDeps, check: TargetCheck): void {
  if (check.problems.length === 0) return;
  const kinds = [...new Set(check.problems.map((problem) => problem.kind))].sort();
  const at = deps.clock.now().getTime();
  deps.transaction((t) =>
    deps.recorder.record(t, {
      at,
      actor: deps.actor,
      ip: null,
      action: 'publish.target.drift',
      target: check.target,
      details: { kinds, count: check.problems.length },
    }),
  );
  deps.logger.warn({
    event: 'publish.target.drift',
    target: check.target,
    kinds,
    problems: check.problems.slice(0, MAX_REPORTED),
  });
}

/** Vérifie une cible ; tout écart est audité et journalisé, rien n'est modifié sur la cible. */
export async function verifyTarget(
  deps: VerifyDeps,
  target: PublishTarget,
  endpoint: TargetEndpoint,
  signal?: AbortSignal,
): Promise<TargetCheck> {
  const actives = describePublications(deps, activeGenerationsOnTarget(deps.db, target.name));
  const unfinished = describePublications(deps, unfinishedGenerationsOnTarget(deps.db, target.name));
  const check: TargetCheck = { target: target.name, problems: [], verifiedChannels: 0 };
  try {
    check.problems.push(...(await checkTargetFiles(deps, target, actives, unfinished)));
  } catch (error) {
    deps.logger.warn({
      event: 'publish.target.unreadable',
      target: target.name,
      code: errorCode(error, 'TARGET_UNAVAILABLE'),
    });
    check.problems.push({ kind: 'unavailable', path: null });
  }
  if (endpoint.verify) {
    const http = await checkHttp(deps, endpoint, actives, signal);
    check.problems.push(...http.problems);
    check.verifiedChannels = http.verified;
  }
  report(deps, check);
  return check;
}
