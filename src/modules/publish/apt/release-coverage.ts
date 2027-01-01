import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import { parseRelease } from '#formats/deb/release.js';

// La signature d'une génération APT ne porte que sur Release : les index ne sont authentifiés que par les
// empreintes qu'il liste. Ce contrôle relie les fichiers de la génération à ce Release signé.

const SIGNED_FILES: ReadonlySet<string> = new Set(['Release', 'InRelease', 'Release.gpg']);
/** Index nommé par son contenu, courant ou d'une génération précédente (donc absent du Release). */
const BY_HASH = /\/by-hash\/SHA512\/([0-9a-f]{128})$/;

const invalid = (path: string, reason: string) =>
  new LockmasterError('PUBLISH_STAGING_INVALID', `index ${path} ${reason}`);

function digest(algorithm: 'sha256' | 'sha512', data: Uint8Array): string {
  return createHash(algorithm).update(data).digest('hex');
}

/**
 * Lève PUBLISH_STAGING_INVALID sauf si chaque fichier listé dans `release` est présent avec sa taille et son
 * sha256, son by-hash courant est présent, chaque by-hash porte le sha512 de son contenu, et aucun autre
 * fichier n'est présent.
 */
export function assertReleaseCovers(release: string, files: ReadonlyMap<string, Uint8Array>): void {
  const listed = new Set<string>();
  const { checksums } = parseRelease(release);
  for (const { path, size, hash } of checksums.SHA256) {
    listed.add(path);
    const data = files.get(path);
    if (data === undefined) throw invalid(path, 'listé dans Release mais absent');
    const isIdentical = data.length === size && digest('sha256', data) === hash;
    if (!isIdentical) throw invalid(path, 'différent de celui listé dans Release');
  }
  for (const { path, hash } of checksums.SHA512) {
    const byHash = posix.join(posix.dirname(path), 'by-hash/SHA512', hash);
    if (!files.has(byHash)) throw invalid(path, 'sans son by-hash');
  }
  for (const [path, data] of files) {
    if (listed.has(path) || SIGNED_FILES.has(path)) continue;
    const expected = BY_HASH.exec(path)?.[1];
    if (expected === undefined) throw invalid(path, 'absent de Release');
    if (digest('sha512', data) !== expected) throw invalid(path, 'différent de son nom');
  }
}
