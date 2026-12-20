import { lstatSync, type Stats } from 'node:fs';
import { dirname } from 'node:path';
import { LockmasterError } from '../../domain/errors.js';
import type { Identity } from '../privileges.js';

// Chemins où `lockmaster init` crée quelque chose en root (data_dir, clé maîtresse du signataire).

export function unsafeInRoot(code: string, path: string, reason: string): LockmasterError {
  return new LockmasterError(code, `${path} : ${reason} ; refus de continuer en root`);
}

/**
 * Chaque dossier parent de `path` doit être sûr (à la manière d'OpenSSH) : vrai dossier, appartenant
 * à root, non modifiable par le groupe ni par « others » (sauf dossier à sticky bit). Sinon un autre
 * compte pourrait orienter la création faite par root. Aucun dossier n'est créé ici.
 */
export function checkRootOwnedAncestors(path: string, superuser: Identity, code: string): void {
  const rootUids = [0, superuser.uid];
  for (let current = dirname(path); ; current = dirname(current)) {
    let stat: Stats;
    try {
      stat = lstatSync(current);
    } catch {
      throw unsafeInRoot(code, current, "dossier parent absent (aucun dossier intermédiaire n'est créé en root)");
    }
    if (!stat.isDirectory()) throw unsafeInRoot(code, current, 'dossier parent qui est un lien ou un fichier');
    if (!rootUids.includes(stat.uid)) {
      throw unsafeInRoot(code, current, `dossier parent appartenant à ${stat.uid} et non à root`);
    }
    if ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0) {
      throw unsafeInRoot(code, current, 'dossier parent modifiable par le groupe ou par « others »');
    }
    if (current === dirname(current)) return;
  }
}
