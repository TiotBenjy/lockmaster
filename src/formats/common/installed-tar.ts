// Archive tar des fichiers installés (data.tar d'un .deb, membre de données d'un .apk) : ses octets passent
// vers l'antivirus pendant que ses en-têtes alimentent l'inventaire de la règle `sensitive-content`
// (docs/03 §2.1, SEC-02). L'inventaire n'existe qu'une fois l'archive lue en entier et sans erreur.

import type { InstalledEntry } from '#domain/content-inventory.js';
import { FormatError } from './errors.js';
import type { InstalledTar } from './installed-tar.types.js';
import { InventoryBuilder, installedPath } from './inventory.js';
import type { FormatLimits } from './limits.js';
import type { ResolvedTarHeader } from './tar-header.types.js';
import { scanTarStream } from './tar-stream.js';

function installedEntry(entry: ResolvedTarHeader): InstalledEntry {
  const installed = {
    path: installedPath(entry.path),
    type: entry.type,
    mode: entry.mode,
    xattrs: entry.xattrs,
    userIsRoot: entry.userIsRoot,
    groupIsRoot: entry.groupIsRoot,
  };
  if (entry.linkTarget !== undefined) return { ...installed, linkTarget: entry.linkTarget };
  return installed;
}

/** `observe` reçoit chaque entrée telle qu'écrite dans l'archive, avant normalisation de son chemin. */
export function installedTar(
  data: AsyncIterable<Uint8Array>,
  limits: FormatLimits,
  requireEndMarker: boolean,
  observe?: (entry: ResolvedTarHeader) => void,
): InstalledTar {
  const builder = new InventoryBuilder();
  let complete = false;
  async function* passthrough(): AsyncGenerator<Uint8Array> {
    const scanned = scanTarStream(data, {
      maxEntries: limits.maxInstalledFiles,
      maxExtendedHeaderBytes: limits.maxFieldBytes,
      pax: 'installed',
      requireEndMarker,
      onEntry: (entry) => {
        builder.add(installedEntry(entry));
        observe?.(entry);
      },
    });
    yield* scanned;
    complete = true;
  }
  return {
    data: passthrough(),
    inventory: () => {
      if (!complete) throw new FormatError('FORMAT_TRUNCATED', 'inventaire demandé avant la fin de l archive');
      return builder.build();
    },
  };
}
