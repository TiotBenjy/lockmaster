import { setImmediate as nextTurn } from 'node:timers/promises';
import { compareRpmIdentity, repodataPackage } from '#formats/rpm/repodata.js';
import type { RpmRepodataEntry } from '#formats/rpm/repodata.types.js';
import { assertResigned, describeRpm } from './described-rpm.js';
import { REPODATA_TYPES, type RepodataWriter } from './repodata-files.js';
import type { RpmPublisherOptions } from './types.js';
import type { PackagesToWrite } from './write-packages.types.js';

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

export async function writePackages(
  { packages, current, indexes, hrefOf }: PackagesToWrite,
  options: RpmPublisherOptions,
): Promise<void> {
  const pause = createPause();
  for (const pkg of [...packages].sort(compareRpmIdentity)) {
    const described = describeRpm(pkg, options);
    await pause();
    if (current.has(pkg.id)) await assertResigned(described, options);
    const writers = indexes.filter((index) => index.packages.has(pkg.id)).map((index) => index.writer);
    await writePackage({ ...described.entry, href: hrefOf(pkg) }, writers, pause);
  }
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
