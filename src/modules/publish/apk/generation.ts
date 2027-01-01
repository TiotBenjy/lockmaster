import { z } from 'zod';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import { LockmasterError } from '#domain/errors.js';
import { nameAllowed } from '#domain/signing-key.js';
import { buildApkIndexArchive, buildApkIndexBlock } from '#formats/apk/index-builder.js';
import type { ApkIndexBlock } from '#formats/apk/index-builder.types.js';
import { claimedNames } from '#formats/apk/signing-input.js';
import { FormatError } from '#formats/common/errors.js';
import { apkPackagePath } from '#storage/paths.js';
import { manifestOf } from '../manifest.js';
import type {
  ContentRequest,
  GenerationContent,
  GenerationPackageEntry,
  IndexOmission,
  PublishedRepository,
  SlowIndex,
} from '../publisher.types.js';
import type { ApkPublisherOptions } from './types.js';

// Contenu d'une génération APK d'un canal (docs/03 §4.2 et §4.3), sans I/O : un index par architecture du
// dépôt. Un paquet `noarch` garde `A:noarch` et figure dans chacun ; apk cherche son fichier dans le dossier
// que nomme `A:`, donc un seul fichier sous `noarch/` sert toutes les architectures.

const NOARCH = 'noarch';
/**
 * Somme des `D:` x `p:` des paquets d'un index au-delà de laquelle la publication le signale : environ 0,6 s par
 * commande apk. Le plus gros index officiel (community d'Alpine 3.22, 20 741 paquets) totalise 731 437. Jamais un
 * refus : le canal resterait bloqué, correctifs compris ; la limite relève de l'admission et de la promotion.
 */
const SLOW_INDEX_COST = 4_194_304;
const controlSchema = z.record(z.string(), z.string());

/** Fichier d'index d'une architecture, relatif au dossier de la génération. */
export function indexFile(arch: string): string {
  return `${arch}/APKINDEX.tar.gz`;
}

/** Un paquet de cette architecture peut figurer dans l'index de `indexArch`. */
export function belongsToIndex(arch: string, indexArch: string): boolean {
  return arch === indexArch || arch === NOARCH;
}

/** Désigne le paquet fautif : sans cela, l'échec de tout le canal serait inexplicable. */
function describePackage(pkg: PublishablePackage): string {
  return `paquet ${JSON.stringify(`${pkg.name} ${pkg.version}`.slice(0, 200))} (${pkg.id})`;
}

function metadataInvalid(pkg: PublishablePackage, reason: string): LockmasterError {
  return new LockmasterError('PUBLISH_METADATA_INVALID', `${describePackage(pkg)} : ${reason}`);
}

function readControl(pkg: PublishablePackage): Record<string, string> {
  try {
    return controlSchema.parse(JSON.parse(pkg.metadata));
  } catch {
    throw metadataInvalid(pkg, 'métadonnées illisibles en base');
  }
}

/**
 * Le signataire refuse l'index entier si un nom revendiqué sort des motifs liés à la clé, sans pouvoir dire
 * lequel : le contrôle est fait ici pour nommer le paquet. Le signataire reste seul juge.
 */
function assertNamesAllowed(repo: PublishedRepository, pkg: PublishablePackage, provides: string | undefined): void {
  // Sans motifs, tout est refusé.
  const allowedNames = repo.allowedNames ?? [];
  for (const name of [pkg.name, ...claimedNames(provides ?? '', '')]) {
    if (nameAllowed(name, allowedNames)) continue;
    const claimed = JSON.stringify(name.slice(0, 128));
    throw new LockmasterError(
      'PUBLISH_NAME_NOT_ALLOWED',
      `${describePackage(pkg)} : nom ${claimed} hors des motifs du dépôt ${repo.name}`,
    );
  }
}

function indexBlock(repo: PublishedRepository, pkg: PublishablePackage, options: ApkPublisherOptions): ApkIndexBlock {
  const control = readControl(pkg);
  const indexChecksum = options.indexChecksum(pkg);
  if (indexChecksum === undefined) throw metadataInvalid(pkg, 'identifiant C: absent de la base');
  const { name, version, arch, size } = pkg;
  let block: ApkIndexBlock;
  try {
    block = buildApkIndexBlock({ name, version, arch, size, indexChecksum, control });
  } catch (error) {
    if (!(error instanceof FormatError)) throw error;
    throw metadataInvalid(pkg, error.message);
  }
  assertNamesAllowed(repo, pkg, control['provides']);
  return block;
}

function byPath(a: GenerationPackageEntry, b: GenerationPackageEntry): number {
  if (a.path < b.path) return -1;
  if (a.path > b.path) return 1;
  return 0;
}

/** Texte de DESCRIPTION, qu'`apk update` affiche. Le signataire refuserait le mot « ustar » d'un nom de dépôt. */
function indexDescription(repoName: string): string {
  if (repoName.includes('ustar')) return 'Lockmaster';
  return `Lockmaster ${repoName}`;
}

export function buildApkGeneration(
  { generation, packages: candidates }: Pick<ContentRequest, 'generation' | 'packages'>,
  options: ApkPublisherOptions,
): GenerationContent {
  const { repo, channel } = generation;
  // Un paquet d'une architecture que le dépôt ne publie pas ne serait dans aucun index : il n'est pas envoyé
  // non plus (l'upload le refuse ; ce filtre couvre une base modifiée par ailleurs).
  const packages = candidates.filter((pkg) => pkg.arch === NOARCH || repo.archs.includes(pkg.arch));

  const blocks: ApkIndexBlock[] = [];
  const entries: GenerationPackageEntry[] = [];
  const omissions: IndexOmission[] = [];
  for (const pkg of packages) {
    const block = indexBlock(repo, pkg, options);
    blocks.push(block);
    if (block.omitted.length > 0) omissions.push({ packageId: pkg.id, fields: block.omitted });
    const { name, version, arch } = pkg;
    const path = apkPackagePath({ repo: repo.name, channel, arch, name, version });
    entries.push({ path, artifact: pkg.sha256, size: pkg.size });
  }
  entries.sort(byPath);

  const files = new Map<string, Uint8Array>();
  const slowIndexes: SlowIndex[] = [];
  for (const arch of repo.archs) {
    const listed = blocks.filter((block) => belongsToIndex(block.arch, arch));
    files.set(indexFile(arch), buildApkIndexArchive(indexDescription(repo.name), listed));
    const resolutionCost = listed.reduce((total, block) => total + block.resolutionCost, 0);
    if (resolutionCost > SLOW_INDEX_COST) slowIndexes.push({ arch, resolutionCost, threshold: SLOW_INDEX_COST });
  }
  return { files, entries, manifestSha256: manifestOf(packages), omissions, slowIndexes };
}
