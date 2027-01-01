import { posix } from 'node:path';
import type { PublishableIdentity } from '#db/repos/publication.types.js';
import { writeRepomd } from '#formats/rpm/repomd.js';
import { type ArchDirectory, rpmPackagePath, rpmRepodataPath } from '#storage/paths.js';
import { belongsToIndex, byPath } from '../index-packages.js';
import { manifestOf } from '../manifest.js';
import type {
  AbandonedIndex,
  GenerationContent,
  GenerationPackageEntry,
  GenerationRef,
  IdentityContentRequest,
  SlowIndex,
} from '../publisher.types.js';
import { IndexPlan } from './index-plan.js';
import type { RepodataFiles, RpmPublisherOptions } from './types.js';
import { writePackages } from './write-packages.js';

// Contenu d'une génération RPM d'un canal (docs/03 §3.2 et §3.3, ADR-0003) : un dossier repodata/ par
// architecture du dépôt. Un paquet `noarch` est listé et publié dans chacune : `location` est relatif au dossier
// de l'architecture, et un chemin en `../` est refusé.
// Chaque génération contient aussi les fichiers listés par les repomd.xml des générations précédentes conservées,
// pour qu'un client qui a lu l'ancien repomd.xml trouve encore primary.xml après la bascule (comme by-hash d'APT).
// Seules les identités des paquets restent en mémoire ; write-packages.ts relit chacun au moment de l'écrire.

/**
 * primary.xml et filelists.xml réunis : vers cette taille, dnf 4.14 (Rocky 9) met environ 8 s à relire l'index
 * après chaque publication, et son temps croît plus vite que la taille (41 s pour 698 Mo ; docs/03 §3.3). Jamais un
 * refus : le canal resterait bloqué, correctifs compris ; la limite relève de l'admission et de la promotion.
 */
const DEFAULT_SLOW_INDEX_BYTES = 256 * 1024 * 1024;
const encoder = new TextEncoder();

/** Dossier repodata/ d'une architecture, relatif au dossier de la génération. */
export function repodataDirectory(arch: string): string {
  return `${arch}/repodata`;
}

/**
 * Paquets publiables dans l'une des architectures du dépôt. Un paquet d'une autre architecture ne serait dans
 * aucun index (l'upload le refuse ; ce filtre couvre une base modifiée par ailleurs). Une génération relue en
 * base donne un `noarch` une fois par architecture publiée : il n'est gardé qu'une fois.
 */
function publishedPackages(packages: readonly PublishableIdentity[], archs: readonly string[]): PublishableIdentity[] {
  const selected = new Map<string, PublishableIdentity>();
  for (const pkg of packages) {
    if (archs.some((arch) => belongsToIndex(pkg.arch, arch))) selected.set(pkg.id, pkg);
  }
  return [...selected.values()];
}

function listedIn(arch: string, packages: readonly PublishableIdentity[]): PublishableIdentity[] {
  return packages.filter((pkg) => belongsToIndex(pkg.arch, arch));
}

function publishedPath(directory: ArchDirectory, { name, version, arch, sha256 }: PublishableIdentity): string {
  return rpmPackagePath({ ...directory, name, version, packageArch: arch, sha256 });
}

export async function buildRpmGeneration(
  { generation, packages, previousPackages, date }: Omit<IdentityContentRequest, 'validUntil'>,
  options: RpmPublisherOptions,
): Promise<GenerationContent> {
  const { archs } = generation.repo;
  const current = publishedPackages(packages, archs);
  const previous = previousPackages().map((list) => publishedPackages(list, archs));
  const revision = Math.floor(date.getTime() / 1000);
  const { repodata, abandonedIndexes } = await writeIndexes({ generation, current, previous, revision }, options);

  const files = new Map<string, Uint8Array>();
  for (const [arch, indexes] of repodata) addArchitecture(files, { arch, revision }, indexes);
  const entries = packageEntries(generation, current);
  const slowIndexes = slowIndexesOf(repodata, options.slowIndexBytes ?? DEFAULT_SLOW_INDEX_BYTES);
  return { files, entries, manifestSha256: manifestOf(current), slowIndexes, abandonedIndexes };
}

interface IndexesToWrite {
  readonly generation: GenerationRef;
  readonly current: readonly PublishableIdentity[];
  readonly previous: readonly (readonly PublishableIdentity[])[];
  readonly revision: number;
}

interface WrittenIndexes {
  /** Index de chaque architecture, le courant d'abord, puis ceux des générations précédentes qui en diffèrent. */
  readonly repodata: ReadonlyMap<string, readonly RepodataFiles[]>;
  readonly abandonedIndexes: readonly AbandonedIndex[];
}

async function writeIndexes(
  { generation, current, previous, revision }: IndexesToWrite,
  options: RpmPublisherOptions,
): Promise<WrittenIndexes> {
  const { archs } = generation.repo;
  const plan = new IndexPlan();
  for (const arch of archs) plan.addCurrent(arch, listedIn(arch, current));
  for (const arch of archs) {
    for (const list of previous) plan.addPrevious(arch, listedIn(arch, list));
  }
  const packages = publishedPackages([...previous.flat(), ...current], archs);
  const currentIds = new Set(current.map(({ id }) => id));
  const hrefOf = (pkg: PublishableIdentity) => relativePath(generation, pkg);
  try {
    const indexes = await plan.open();
    const abandoned = await writePackages({ packages, current: currentIds, indexes, hrefOf }, options);
    const repodata = await plan.close(revision, abandoned);
    return { repodata, abandonedIndexes: plan.describeAbandoned(abandoned) };
  } finally {
    plan.destroy();
  }
}

/** `location` d'un paquet, relatif au dossier de l'architecture : il n'en dépend donc pas. */
function relativePath({ repo, channel }: GenerationRef, pkg: PublishableIdentity): string {
  const arch = repo.archs.find((candidate) => belongsToIndex(pkg.arch, candidate)) ?? pkg.arch;
  const directory = { repo: repo.name, channel, arch };
  return posix.relative(posix.dirname(rpmRepodataPath(directory)), publishedPath(directory, pkg));
}

function packageEntries(
  { repo, channel }: GenerationRef,
  packages: readonly PublishableIdentity[],
): GenerationPackageEntry[] {
  const entries: GenerationPackageEntry[] = [];
  for (const arch of repo.archs) {
    for (const pkg of listedIn(arch, packages)) {
      const path = publishedPath({ repo: repo.name, channel, arch }, pkg);
      entries.push({ path, artifact: pkg.sha256, size: pkg.size });
    }
  }
  return entries.sort(byPath);
}

/** Écrit le repomd.xml de l'index courant, et les fichiers de tous. */
function addArchitecture(
  files: Map<string, Uint8Array>,
  { arch, revision }: { arch: string; revision: number },
  indexes: readonly RepodataFiles[],
): void {
  const directory = repodataDirectory(arch);
  for (const index of indexes) {
    for (const [name, data] of index.files) files.set(`${directory}/${name}`, data);
  }
  const [current] = indexes;
  if (current === undefined) return;
  files.set(`${directory}/repomd.xml`, encoder.encode(writeRepomd({ revision, data: current.data })));
}

/** Index courants dont dnf charge plus de `threshold` octets à chaque lecture. */
function slowIndexesOf(repodata: ReadonlyMap<string, readonly RepodataFiles[]>, threshold: number): SlowIndex[] {
  const slow: SlowIndex[] = [];
  for (const [arch, [current]] of repodata) {
    if (current === undefined) continue;
    const resolutionCost = current.data.primary.openSize + current.data.filelists.openSize;
    if (resolutionCost > threshold) slow.push({ arch, resolutionCost, threshold });
  }
  return slow;
}
