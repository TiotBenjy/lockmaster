// Longueur d'un chemin de dossier (docs/03 §4.3). Dans la base du client, le chemin du premier dossier d'un paquet
// partage un tampon de 5120 octets avec ses propres lignes et avec celles, pas encore vidées, des paquets sans
// dossier qui le précèdent. Avec un chemin de 4080 octets, deux de ces paquets suffisent à tronquer la base.

import { FormatError } from '../common/errors.js';
import type { ResolvedTarHeader } from '../common/tar-header.types.js';

/** Maximum officiel : 176 (25 902 des 26 388 paquets x86_64 d'Alpine 3.22, tous ceux d'au plus 20 Mo). */
const MAX_DIRECTORY_PATH_BYTES = 1024;

/**
 * Tous les dossiers sont contrôlés : n'importe lequel peut être le premier du paquet. Un fichier dont le dossier
 * n'a pas d'entrée n'est pas concerné : apk refuse de l'installer et n'écrit pas ce dossier (« no dirent in
 * archive », mesuré sur 2.14.4 et 2.14.12).
 */
export function requireBoundedDirectoryPath({ type, path }: ResolvedTarHeader): void {
  if (type !== 'directory') return;
  // apk n'enlève qu'une barre finale et garde le reste du nom tel quel.
  const writtenPath = path.endsWith('/') ? path.slice(0, -1) : path;
  if (Buffer.byteLength(writtenPath) <= MAX_DIRECTORY_PATH_BYTES) return;
  const reason = `chemin de dossier de plus de ${MAX_DIRECTORY_PATH_BYTES} octets`;
  throw new FormatError('FORMAT_LIMIT_EXCEEDED', `paquet APK : ${reason}`);
}
