import { posix } from 'node:path';
import { setImmediate as nextTurn } from 'node:timers/promises';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { writeRepomd } from '#formats/rpm/repomd.js';
import { type RpmArchDirectory, rpmPackagePath, rpmRepodataPath } from '#storage/paths.js';
import { manifestOf } from '../apt/generation.js';
import type {
  ContentRequest,
  GenerationContent,
  GenerationPackageEntry,
  GenerationRef,
  SlowIndex,
} from '../publisher.types.js';
import { assertResigned, describeRpm } from './described-rpm.js';
import { buildRepodataFiles } from './repodata-files.js';
import type { DescribedRpm, RpmPublisherOptions } from './types.js';

// Contenu d'une génération RPM d'un canal (docs/03 §3.2 et §3.3, ADR-0003) : un dossier repodata/ par
// architecture du dépôt. Un paquet `noarch` est listé et publié dans chacune : `location` est relatif au dossier
// de l'architecture, et un chemin en `../` est refusé.
// Chaque génération contient aussi les fichiers listés par les repomd.xml des générations précédentes conservées,
// pour qu'un client qui a lu l'ancien repomd.xml trouve encore primary.xml après la bascule (comme by-hash d'APT).

const NOARCH = 'noarch';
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

/** Un paquet de cette architecture est listé dans l'index de `indexArch`. */
export function belongsToIndex(arch: string, indexArch: string): boolean {
  return arch === indexArch || arch === NOARCH;
}

function byPath(a: GenerationPackageEntry, b: GenerationPackageEntry): number {
  if (a.path < b.path) return -1;
  if (a.path > b.path) return 1;
  return 0;
}

/** Lit les paquets un par un, chacun une seule fois même s'il figure dans plusieurs générations. */
class PackageReader {
  readonly #options: RpmPublisherOptions;
  readonly #described = new Map<string, DescribedRpm>();

  constructor(options: RpmPublisherOptions) {
    this.#options = options;
  }

  /**
   * Paquets publiables dans l'une des architectures du dépôt. Un paquet d'une autre architecture ne serait dans
   * aucun index (l'upload le refuse ; ce filtre couvre une base modifiée par ailleurs). Une génération relue en
   * base donne un `noarch` une fois par architecture publiée : il n'est gardé qu'une fois.
   */
  async read(packages: readonly PublishablePackage[], archs: readonly string[]): Promise<DescribedRpm[]> {
    const selected = new Map<string, DescribedRpm>();
    for (const pkg of packages) {
      if (!archs.some((arch) => belongsToIndex(pkg.arch, arch))) continue;
      let described = this.#described.get(pkg.id);
      if (described === undefined) {
        described = describeRpm(pkg, this.#options);
        this.#described.set(pkg.id, described);
        await nextTurn();
      }
      selected.set(pkg.id, described);
    }
    return [...selected.values()];
  }
}

function publishedPath(directory: RpmArchDirectory, { name, version, arch }: PublishablePackage): string {
  return rpmPackagePath({ ...directory, name, version, packageArch: arch });
}

function repodataEntry(directory: RpmArchDirectory, { pkg, entry }: DescribedRpm): RpmRepodataEntry {
  const root = posix.dirname(rpmRepodataPath(directory));
  return { ...entry, href: posix.relative(root, publishedPath(directory, pkg)) };
}

function listedIn(arch: string, packages: readonly DescribedRpm[]): DescribedRpm[] {
  return packages.filter(({ pkg }) => belongsToIndex(pkg.arch, arch));
}

const manifest = (packages: readonly DescribedRpm[]): string => manifestOf(packages.map(({ pkg }) => pkg));

export async function buildRpmGeneration(
  { generation, packages, previousPackages, date }: Omit<ContentRequest, 'validUntil'>,
  options: RpmPublisherOptions,
): Promise<GenerationContent> {
  const { repo, channel } = generation;
  const reader = new PackageReader(options);
  const current = await reader.read(packages, repo.archs);
  for (const described of current) await assertResigned(described, options);
  const previous: DescribedRpm[][] = [];
  for (const list of previousPackages()) previous.push(await reader.read(list, repo.archs));

  const files = new Map<string, Uint8Array>();
  const entries: GenerationPackageEntry[] = [];
  const slowIndexes: SlowIndex[] = [];
  const threshold = options.slowIndexBytes ?? DEFAULT_SLOW_INDEX_BYTES;
  for (const arch of repo.archs) {
    const directory = { repo: repo.name, channel, arch };
    const listed = listedIn(arch, current);
    for (const { pkg } of listed) {
      entries.push({ path: publishedPath(directory, pkg), artifact: pkg.sha256, size: pkg.size });
    }
    const openBytes = await addArchitecture(files, { generation, arch, date }, listed);
    if (openBytes > threshold) slowIndexes.push({ arch, resolutionCost: openBytes, threshold });
    await addPreviousIndexes(files, directory, { listed, previous });
  }
  entries.sort(byPath);
  return { files, entries, manifestSha256: manifest(current), slowIndexes };
}

/** Écrit repomd.xml et ses trois fichiers ; rend la taille décompressée de ceux que dnf charge à chaque lecture. */
async function addArchitecture(
  files: Map<string, Uint8Array>,
  { generation, arch, date }: { generation: GenerationRef; arch: string; date: Date },
  listed: readonly DescribedRpm[],
): Promise<number> {
  const directory = { repo: generation.repo.name, channel: generation.channel, arch };
  const revision = Math.floor(date.getTime() / 1000);
  const repodata = await buildRepodataFiles(
    listed.map((described) => repodataEntry(directory, described)),
    revision,
  );
  for (const [name, data] of repodata.files) files.set(`${repodataDirectory(arch)}/${name}`, data);
  files.set(`${repodataDirectory(arch)}/repomd.xml`, encoder.encode(writeRepomd({ revision, data: repodata.data })));
  return repodata.data.primary.openSize + repodata.data.filelists.openSize;
}

/** Ajoute primary, filelists et other des générations précédentes : mêmes paquets, mêmes octets, même nom. */
async function addPreviousIndexes(
  files: Map<string, Uint8Array>,
  directory: RpmArchDirectory,
  { listed, previous }: { listed: readonly DescribedRpm[]; previous: readonly (readonly DescribedRpm[])[] },
): Promise<void> {
  // Une génération de même contenu a déjà ses fichiers : une republication sans changement ne coûte rien de plus.
  const written = new Set([manifest(listed)]);
  for (const packages of previous) {
    const wasListed = listedIn(directory.arch, packages);
    const key = manifest(wasListed);
    if (written.has(key)) continue;
    written.add(key);
    const repodata = await buildRepodataFiles(
      wasListed.map((described) => repodataEntry(directory, described)),
      0,
    );
    for (const [name, data] of repodata.files) files.set(`${repodataDirectory(directory.arch)}/${name}`, data);
  }
}
