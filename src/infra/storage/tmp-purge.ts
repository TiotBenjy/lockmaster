import type { Stats } from 'node:fs';
import { lstat, readdir, rm, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import type { TmpPurgeOptions, TmpPurgeResult } from './tmp-purge.types.js';

// Purge de data/tmp au démarrage de `serve` (docs/08 §4 bis) : uploads interrompus (`<32 hex>.part` de
// FsBlobs) et dossiers d'appel de Grype laissés par un arrêt brutal. Seul le contenu du dossier est visé :
// aucun lien symbolique n'est suivi (lstat, puis suppression de l'entrée elle-même) et un dossier tmp qui
// est un lien ou n'est pas un dossier fait refuser le démarrage. Les noms viennent de readdir, jamais d'un
// paquet, et ne sont pas journalisés.

/**
 * Âge minimal d'une entrée supprimée. Un autre processus lockmaster peut écrire dans tmp/ au même moment
 * (un second `serve` lancé par erreur purge avant d'échouer sur le port occupé, une commande CLI) : une
 * entrée récente peut être en cours d'écriture. 24 h dépasse largement la plus longue écriture bornée
 * (mise à jour de la base Grype : 2 h au plus ; analyse Grype, clamd : 1 h au plus).
 */
export const TMP_PURGE_MIN_AGE_MS = 24 * 3_600_000;

interface PurgeCounts {
  removed: number;
  kept: number;
  failed: number;
}

function errnoOf(error: unknown): string | undefined {
  if (error instanceof Error && 'code' in error && typeof error.code === 'string') return error.code;
  return undefined;
}

/** Vrai si `dir` est un vrai dossier ; faux s'il n'existe pas ; erreur s'il est un lien ou autre chose. */
async function isPurgeableDirectory(dir: string): Promise<boolean> {
  let stats: Stats;
  try {
    stats = await lstat(dir);
  } catch (error) {
    if (errnoOf(error) === 'ENOENT') return false;
    throw error;
  }
  if (stats.isSymbolicLink()) {
    throw new LockmasterError('PATH_TMP_UNSAFE', `${dir} est un lien symbolique : purge refusée`);
  }
  if (!stats.isDirectory()) throw new LockmasterError('PATH_TMP_INVALID', `${dir} n'est pas un dossier`);
  return true;
}

/** Supprime l'entrée elle-même : un lien est retiré sans suivre sa cible, un dossier sans traverser ses liens. */
async function removeEntry(path: string, stats: Stats): Promise<void> {
  if (stats.isDirectory()) {
    await rm(path, { recursive: true, force: true });
    return;
  }
  await unlink(path);
}

async function purgeEntry(options: TmpPurgeOptions, name: string, counts: PurgeCounts): Promise<void> {
  const path = join(options.dir, name);
  try {
    const stats = await lstat(path);
    const ageMs = options.clock.now().getTime() - stats.mtimeMs;
    if (ageMs < TMP_PURGE_MIN_AGE_MS) {
      counts.kept += 1;
      return;
    }
    await removeEntry(path, stats);
    counts.removed += 1;
  } catch (error) {
    // Entrée déjà retirée par son écrivain entre readdir et la suppression : rien à faire.
    if (errnoOf(error) === 'ENOENT') return;
    // Un reste non supprimé n'occupe que de la place : le démarrage continue, l'opérateur est prévenu.
    counts.failed += 1;
    options.logger.warn({ event: 'storage.tmp_purge_failed', code: errnoOf(error) }, 'temporary entry not purged');
  }
}

export async function purgeTmpDirectory(options: TmpPurgeOptions): Promise<TmpPurgeResult> {
  const counts: PurgeCounts = { removed: 0, kept: 0, failed: 0 };
  if (await isPurgeableDirectory(options.dir)) {
    for (const name of await readdir(options.dir)) await purgeEntry(options, name, counts);
  }
  options.logger.info({ event: 'storage.tmp_purged', ...counts }, 'temporary directory purged');
  return counts;
}
