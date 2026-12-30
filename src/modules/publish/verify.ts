import { createHash } from 'node:crypto';
import { activeGenerationsOnTarget, recordVerification } from '#db/repos/publication.js';
import type { ActiveTargetGeneration } from '#db/repos/publication.types.js';
import { generationPaths } from './build.js';
import { errorCode, privateFiles, targetState } from './push.js';
import { readStagedFile, stagedDirectory } from './staging.js';
import type { PublishTarget } from './targets/types.js';
import type { TargetCheck, TargetEndpoint, TargetProblem, VerifyDeps } from './verify.types.js';

// Vérification d'une cible (ADR-0003 étape 5, docs/06 §3) : l'application est le seul écrivain de la
// cible, donc tout écart avec la base est une dérive (cible modifiée, restaurée ou falsifiée). Contrôles :
// fichier d'état, liens `dists/<suite>`, liens ou fichiers spéciaux que l'application n'a pas créés (un
// lien de public/ vers private/htpasswd serait servi par nginx), zone privée, et InRelease servi par
// nginx comparé à celui signé, relu en staging. Lecture seule : la réparation passe par une
// resynchronisation (job `publish.resync`).

/** Dossiers de public/ que l'application remplit (le reste de public/ n'est pas servi par nginx). */
const MANAGED_PREFIXES = ['apt', 'keys'];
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

async function checkLinks(target: PublishTarget, actives: readonly ActiveTargetGeneration[]): Promise<TargetProblem[]> {
  const problems: TargetProblem[] = [];
  const expectedLinks = new Set<string>();
  for (const active of actives) {
    const paths = generationPaths(active.repo, active.suite, active.number);
    expectedLinks.add(paths.link);
    const current = await target.readLink(paths.link);
    if (current !== paths.linkTarget) problems.push({ kind: 'link', path: paths.link });
  }
  for (const prefix of MANAGED_PREFIXES) {
    for (const entry of await target.inventory(prefix)) {
      const isUnexpectedLink = entry.kind === 'link' && !expectedLinks.has(entry.path);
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
  actives: readonly ActiveTargetGeneration[],
): Promise<TargetProblem[]> {
  const problems: TargetProblem[] = [];
  if (!sameBytes(await target.readState(), targetState(deps, target))) {
    problems.push({ kind: 'state', path: '.lockmaster-target.json' });
  }
  problems.push(...(await checkLinks(target, actives)));
  if (!sameFiles(await target.readPrivate(), privateFiles(deps))) problems.push({ kind: 'private', path: null });
  return problems;
}

function inReleaseUrl(publicUrl: string, link: string): string {
  const base = publicUrl.endsWith('/') ? publicUrl : `${publicUrl}/`;
  return new URL(`${link}/InRelease`, base).toString();
}

/** Compare l'InRelease servi par nginx avec celui signé ; rend vrai s'ils sont identiques. */
async function inReleaseServed(
  deps: VerifyDeps,
  endpoint: TargetEndpoint,
  active: ActiveTargetGeneration,
  signal?: AbortSignal,
): Promise<boolean> {
  const paths = generationPaths(active.repo, active.suite, active.number);
  const expected = await readStagedFile(stagedDirectory(deps.stagingDir, paths.directory), 'InRelease');
  if (expected === null) return false;
  const served = await deps.probe.get(inReleaseUrl(endpoint.publicUrl, paths.link), signal);
  if (served === null) return false;
  const digest = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
  return digest(served) === digest(expected);
}

async function checkHttp(
  deps: VerifyDeps,
  endpoint: TargetEndpoint,
  actives: readonly ActiveTargetGeneration[],
  signal?: AbortSignal,
): Promise<{ problems: TargetProblem[]; verified: number }> {
  const problems: TargetProblem[] = [];
  let verified = 0;
  for (const active of actives) {
    if (!(await inReleaseServed(deps, endpoint, active, signal))) {
      problems.push({
        kind: 'http',
        path: `${generationPaths(active.repo, active.suite, active.number).link}/InRelease`,
      });
      continue;
    }
    const at = deps.clock.now().getTime();
    deps.transaction((t) => recordVerification(t, endpoint.name, active.channelId, active.number, at));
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
  const actives = activeGenerationsOnTarget(deps.db, target.name);
  const check: TargetCheck = { target: target.name, problems: [], verifiedChannels: 0 };
  try {
    check.problems.push(...(await checkTargetFiles(deps, target, actives)));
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
