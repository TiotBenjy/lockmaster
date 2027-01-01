import { setImmediate as nextTurn } from 'node:timers/promises';
import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';
import { compareRpmIdentity, repodataPackage } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { assertResigned, describeRpm } from './described-rpm.js';
import { REPODATA_TYPES, type RepodataWriter } from './repodata-files.js';
import type { RpmPublisherOptions } from './types.js';
import type { AbandonedIndexes, OpenIndex, PackagesToWrite } from './write-packages.types.js';

// Écriture des paquets dans les index. Un paquet au maximum des limites pèse des dizaines de Mo une fois relu, et un
// canal peut en avoir beaucoup : un seul est en mémoire à la fois, relu une seule fois et écrit dans tous les index
// ouverts qui le listent (architectures, générations précédentes).

/** Durée au-delà de laquelle le fil principal est rendu : le même processus sert l'API et l'interface. */
const MAX_BLOCK_MS = 10;

/** Rend une fonction qui cède la main si le fil principal est tenu depuis trop longtemps, et sinon ne fait rien. */
function createPause(): () => Promise<void> {
  let heldSince = performance.now();
  return async () => {
    if (performance.now() - heldSince < MAX_BLOCK_MS) return;
    await nextTurn();
    heldSince = performance.now();
  };
}

/** Le paquet lui-même est en cause, et non zlib, la base ou le disque. */
function isUnreadablePackage(error: unknown): boolean {
  if (error instanceof FormatError) return true;
  return error instanceof LockmasterError && error.code === 'PUBLISH_METADATA_INVALID';
}

/**
 * Un paquet illisible arrête la publication s'il est dans l'index courant. Sorti du canal, il le bloquerait encore
 * tant qu'une génération conservée le liste : l'index de cette génération est alors abandonné en entier, et un
 * client qui tient l'ancien repomd.xml doit relire le nouveau. Rend les index abandonnés.
 */
export async function writePackages(
  { packages, current, indexes, hrefOf }: PackagesToWrite,
  options: RpmPublisherOptions,
): Promise<AbandonedIndexes> {
  const pause = createPause();
  const abandoned = new Map<OpenIndex, string>();
  for (const pkg of [...packages].sort(compareRpmIdentity)) {
    const listing = indexes.filter((index) => index.packages.has(pkg.id) && !abandoned.has(index));
    if (listing.length === 0) continue;
    try {
      const described = describeRpm(pkg, options);
      await pause();
      if (current.has(pkg.id)) await assertResigned(described, options);
      const writers = listing.map((index) => index.writer);
      await writePackage({ ...described.entry, href: hrefOf(pkg) }, writers, pause);
    } catch (error) {
      const isCurrent = current.has(pkg.id) || listing.some((index) => index.isCurrent);
      if (isCurrent || !isUnreadablePackage(error)) throw error;
      for (const index of listing) {
        index.writer.destroy();
        abandoned.set(index, pkg.id);
      }
    }
  }
  return abandoned;
}

async function writePackage(
  entry: RpmRepodataEntry,
  writers: readonly RepodataWriter[],
  pause: () => Promise<void>,
): Promise<void> {
  for (const type of REPODATA_TYPES) {
    for (const chunk of repodataPackage(type, entry)) {
      await pause();
      if (chunk === '') continue;
      const bytes = Buffer.from(chunk, 'utf8');
      for (const writer of writers) await writer.write(type, bytes);
    }
  }
}
