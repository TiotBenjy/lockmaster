// Octets qu'un paquet ajoute aux index que dnf charge à chaque publication nouvelle (docs/03 §3.3). Mesurés sur le
// texte que la publication écrira : aucune formule à tenir à jour à côté de repodata.ts.

import { setImmediate as nextTurn } from 'node:timers/promises';
import { throwIfAborted } from '../common/errors.js';
import { rpmFilelistsXml, rpmPrimaryXml } from './repodata.js';
import type { RpmRepodataEntry } from './repodata.types.js';

/** Morceaux de 64 Kio comptés d'affilée : un paquet aux limites en donne plus de 1 000 (86 Mo). */
const CHUNKS_PER_TURN = 32;

const DOCUMENTS = [rpmPrimaryXml, rpmFilelistsXml];

function envelopeBytes(document: (typeof DOCUMENTS)[number]): number {
  return Buffer.byteLength([...document([])].join(''));
}

/** Taille de l'élément du paquet dans primary.xml et filelists.xml réunis, décompressés. */
export async function rpmIndexBytes(entry: RpmRepodataEntry, signal?: AbortSignal): Promise<number> {
  let total = 0;
  let chunkCount = 0;
  for (const document of DOCUMENTS) {
    total -= envelopeBytes(document);
    for (const chunk of document([entry])) {
      throwIfAborted(signal);
      total += Buffer.byteLength(chunk);
      chunkCount += 1;
      if (chunkCount % CHUNKS_PER_TURN === 0) await nextTurn();
    }
  }
  return total;
}
