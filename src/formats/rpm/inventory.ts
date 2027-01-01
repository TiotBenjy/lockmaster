// Inventaire des fichiers installés par un RPM, lu dans l'en-tête et non dans le payload : rpm installe
// les fichiers avec le mode, la cible et les capacités de l'en-tête (lib/fsm.c), quel que soit le contenu
// de l'archive cpio (docs/03 §3, règle `sensitive-content`, SEC-02). Les fichiers `%ghost` y figurent
// aussi : rpm ne les crée pas, mais un script peut le faire avec le mode déclaré, ils restent inventoriés.

import type { ContentInventory, InstalledEntry, InstalledEntryType } from '#domain/content-inventory.js';
import { FormatError } from '../common/errors.js';
import { InventoryBuilder } from '../common/inventory.js';
import type { RpmHeader } from './header.js';
import { TAG } from './tags.js';

const invalid = (reason: string): FormatError => new FormatError('FORMAT_INVALID', `en-tête RPM : ${reason}`);

/** Bits S_IFMT du mode (sys/stat.h), écrits par rpmbuild dans FILEMODES avec les droits. */
export const FILE_TYPE_MASK = 0o170000;
export const DIRECTORY_TYPE = 0o040000;
const FILE_TYPES: ReadonlyMap<number, InstalledEntryType> = new Map([
  [0o100000, 'file'],
  [DIRECTORY_TYPE, 'directory'],
  [0o120000, 'symlink'],
  [0o020000, 'character-device'],
  [0o060000, 'block-device'],
  [0o010000, 'fifo'],
]);
const PERMISSION_MASK = 0o7777;
/** FILECAPS se pose à l'installation comme l'attribut étendu des capacités (setcap). */
const CAPABILITY_XATTR = 'security.capability';

/** Tag par fichier : absent, ou un élément par fichier (sinon l'association fichier -> valeur est fausse). */
export function perFile<T>(values: readonly T[], count: number, label: string, optional: boolean): readonly T[] {
  if (values.length === count) return values;
  if (optional && values.length === 0) return values;
  throw invalid(`${label} ne compte pas un élément par fichier`);
}

function entryType(mode: number): InstalledEntryType {
  const type = FILE_TYPES.get(mode & FILE_TYPE_MASK);
  if (type === undefined) throw invalid('type de fichier non pris en charge');
  return type;
}

/** Nom d'utilisateur ou de groupe : absent, rpm installe en root (lib/fsm.c, repli sur l'uid 0). */
function isRootName(name: string | undefined): boolean {
  return name === undefined || name === 'root';
}

/** `files` : chemins absolus déjà validés par readRpmMetadata, dans l'ordre de BASENAMES. */
export function rpmInventory(header: RpmHeader, files: readonly string[]): ContentInventory {
  const count = files.length;
  const modes = perFile(header.uint16(TAG.FILEMODES), count, 'FILEMODES', count === 0);
  const linkTargets = perFile(header.strings(TAG.FILELINKTOS), count, 'FILELINKTOS', true);
  const capabilities = perFile(header.strings(TAG.FILECAPS), count, 'FILECAPS', true);
  const users = perFile(header.strings(TAG.FILEUSERNAME), count, 'FILEUSERNAME', true);
  const groups = perFile(header.strings(TAG.FILEGROUPNAME), count, 'FILEGROUPNAME', true);
  const entries: InstalledEntry[] = files.map((path, index) => {
    const mode = modes[index] ?? 0;
    const type = entryType(mode);
    const hasCapability = (capabilities[index] ?? '') !== '';
    const entry = {
      path,
      type,
      mode: mode & PERMISSION_MASK,
      xattrs: hasCapability ? [CAPABILITY_XATTR] : [],
      userIsRoot: isRootName(users[index]),
      groupIsRoot: isRootName(groups[index]),
    };
    if (type !== 'symlink') return entry;
    const linkTarget = linkTargets[index] ?? '';
    if (linkTarget === '') throw invalid('lien symbolique sans cible');
    return { ...entry, linkTarget };
  });
  // L'en-tête est lu en entier : les liens d'abord, pour qu'une entrée placée sous un lien déclaré après
  // elle (en-tête forgé, non trié) soit vue comme telle.
  const builder = new InventoryBuilder({ hardlinks: false });
  for (const entry of entries) if (entry.type === 'symlink') builder.add(entry);
  for (const entry of entries) if (entry.type !== 'symlink') builder.add(entry);
  return builder.build();
}
