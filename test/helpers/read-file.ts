import { closeSync, fstatSync, openSync, readFileSync, type Stats } from 'node:fs';

/**
 * Métadonnées et contenu lus par un seul descripteur : pas de vérification par chemin puis lecture
 * (CWE-367, alerte CodeQL « file system race condition »).
 */
export function statAndRead(path: string): { stat: Stats; content: string } {
  const fd = openSync(path, 'r');
  try {
    return { stat: fstatSync(fd), content: readFileSync(fd, 'utf8') };
  } finally {
    closeSync(fd);
  }
}
