import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { z } from 'zod';
import type { PublishablePackage } from '#db/repos/publication.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { DebIndexEntry } from '#formats/deb/packages-index.js';
import { buildPackagesIndex } from '#formats/deb/packages-index.js';
import type { ReleaseFile } from '#formats/deb/release-builder.js';
import { buildRelease } from '#formats/deb/release-builder.js';
import { debPoolPath } from '#storage/paths.js';
import type { GenerationPackageEntry, PublishedRepository } from '../publisher.types.js';
import type { AptGenerationContent, AptGenerationInput } from '../types.js';

// Contenu d'une génération APT d'un canal (docs/03 §2.2 à §2.4, ADR-0003), sans I/O.
// Pour chaque composant et architecture : Packages et Packages.gz, tous deux listés dans Release
// (apt ignore sans message un index dont le Packages non compressé n'est pas listé). Les paquets
// `all` sont écrits dans chaque binary-<arch> et `all` n'est pas déclaré dans Architectures.
// by-hash : apt demande by-hash/<algorithme le plus fort listé>/<empreinte> (ici SHA512). Chaque
// génération contient les index des générations précédentes conservées, pour qu'un client qui a lu
// l'ancien InRelease trouve encore ses index après la bascule (pas de « Hash Sum mismatch »).

const controlSchema = z.record(z.string(), z.string());
const encoder = new TextEncoder();

function sha256(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

function sha512(data: Uint8Array): string {
  return createHash('sha512').update(data).digest('hex');
}

/** Composant où vont les paquets : le premier du dépôt, tant que l'upload n'en choisit pas un. */
function packageComponent(repo: PublishedRepository): string {
  const first = repo.components[0];
  if (first === undefined) throw new LockmasterError('PUBLISH_REPO_INVALID', `dépôt sans composant : ${repo.name}`);
  return first;
}

/** Chemin du paquet relatif à la racine du dépôt APT (`pool/...`), tel qu'écrit dans Filename. */
function poolPath(repo: PublishedRepository, pkg: PublishablePackage): string {
  return debPoolPath({
    component: packageComponent(repo),
    source: pkg.sourceName ?? pkg.name,
    name: pkg.name,
    version: pkg.version,
    arch: pkg.arch,
  });
}

/** Chemin publié du paquet, relatif à public/. */
export function aptPackagePath(repo: PublishedRepository, pkg: PublishablePackage): string {
  return `apt/${repo.name}/${poolPath(repo, pkg)}`;
}

function indexEntry(repo: PublishedRepository, pkg: PublishablePackage): DebIndexEntry {
  const control = controlSchema.safeParse(JSON.parse(pkg.metadata));
  if (!control.success) {
    throw new LockmasterError('PUBLISH_METADATA_INVALID', `métadonnées illisibles pour le paquet ${pkg.id}`);
  }
  return {
    control: control.data,
    filename: poolPath(repo, pkg),
    size: pkg.size,
    digests: { md5: pkg.md5, sha1: pkg.sha1, sha256: pkg.sha256, sha512: pkg.sha512 },
  };
}

function belongsToArchitecture(pkg: PublishablePackage, arch: string): boolean {
  return pkg.arch === arch || pkg.arch === 'all';
}

/** `<composant>/binary-<arch>/Packages` et `Packages.gz` pour un ensemble de paquets. */
function indexFiles(repo: PublishedRepository, packages: readonly PublishablePackage[]): Map<string, Uint8Array> {
  const component = packageComponent(repo);
  const files = new Map<string, Uint8Array>();
  for (const currentComponent of repo.components) {
    for (const arch of repo.archs) {
      let selected: PublishablePackage[] = [];
      if (currentComponent === component) {
        selected = packages.filter((pkg) => belongsToArchitecture(pkg, arch));
      }
      const text = buildPackagesIndex(selected.map((pkg) => indexEntry(repo, pkg)));
      const plain = encoder.encode(text);
      // zlib n'écrit ni nom ni date dans l'en-tête gzip : mêmes paquets, mêmes octets.
      const compressed = new Uint8Array(gzipSync(plain, { level: 9 }));
      const directory = `${currentComponent}/binary-${arch}`;
      files.set(`${directory}/Packages`, plain);
      files.set(`${directory}/Packages.gz`, compressed);
    }
  }
  return files;
}

/** Ajoute `<dossier de l'index>/by-hash/SHA512/<empreinte>` pour chaque index donné. */
function addByHash(files: Map<string, Uint8Array>, indexes: ReadonlyMap<string, Uint8Array>): void {
  for (const [path, data] of indexes) {
    const directory = path.slice(0, path.lastIndexOf('/'));
    files.set(`${directory}/by-hash/SHA512/${sha512(data)}`, data);
  }
}

function releaseFiles(indexes: ReadonlyMap<string, Uint8Array>): ReleaseFile[] {
  const result: ReleaseFile[] = [];
  for (const [path, data] of indexes) {
    result.push({ path, size: data.length, sha256: sha256(data), sha512: sha512(data) });
  }
  return result;
}

function byPath(a: GenerationPackageEntry, b: GenerationPackageEntry): number {
  if (a.path < b.path) return -1;
  if (a.path > b.path) return 1;
  return 0;
}

/** Empreinte du contenu d'un canal : sha256 de la liste triée des sha256 publiés. */
export function manifestOf(packages: readonly PublishablePackage[]): string {
  const digests = packages.map((pkg) => pkg.sha256).sort();
  return sha256(encoder.encode(digests.join('\n')));
}

/** Label publié : propre au canal, pour l'épinglage côté client (docs/03 §2.4). */
export function releaseLabel(originLabel: string, suite: string): string {
  return `${originLabel} ${suite}`;
}

export function buildAptGeneration(input: AptGenerationInput): AptGenerationContent {
  const { repo, suite } = input;
  // Un paquet d'une architecture que le dépôt ne publie pas ne serait dans aucun index : il n'est pas
  // envoyé non plus (l'upload le refuse ; ce filtre couvre une base modifiée par ailleurs).
  const packages = input.packages.filter((pkg) => pkg.arch === 'all' || repo.archs.includes(pkg.arch));
  const currentIndexes = indexFiles(repo, packages);

  const release = buildRelease({
    origin: repo.originLabel,
    label: releaseLabel(repo.originLabel, suite),
    suite,
    codename: repo.codename,
    date: input.date,
    validUntil: input.validUntil,
    architectures: repo.archs,
    components: repo.components,
    description: `Lockmaster ${repo.name} ${suite}`,
    files: releaseFiles(currentIndexes),
  });

  const files = new Map(currentIndexes);
  addByHash(files, currentIndexes);
  for (const previousPackages of input.previous) {
    addByHash(files, indexFiles(repo, previousPackages));
  }
  files.set('Release', encoder.encode(release));

  const entries = packages.map((pkg) => ({
    path: aptPackagePath(repo, pkg),
    artifact: pkg.sha256,
    size: pkg.size,
  }));
  entries.sort(byPath);

  return { files, entries, release, manifestSha256: manifestOf(packages) };
}
