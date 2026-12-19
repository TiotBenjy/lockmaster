import { readdirSync, readlinkSync, writeFileSync } from 'node:fs';
import { Worker } from 'node:worker_threads';

// Aides des tests d'ouverture des bases SQLite : descripteurs restés ouverts, verrou exclusif tenu
// par une autre connexion.

/** Vrai si le processus courant garde un descripteur ouvert sur `path` (Linux, /proc/self/fd). */
export function isOpenInProcess(path: string): boolean {
  return readdirSync('/proc/self/fd').some((fd) => {
    try {
      return readlinkSync(`/proc/self/fd/${fd}`) === path;
    } catch {
      return false;
    }
  });
}

/** Écrit un fichier qui n'est pas une base SQLite (en-tête invalide). */
export function writeNotADatabase(path: string): void {
  writeFileSync(path, Buffer.alloc(4096, 0x41));
}

/**
 * Une autre connexion (fil séparé) prend un verrou exclusif sur la base `path` et le relâche après
 * `holdMs` ; la promesse se résout quand le verrou est pris, `released` quand il est relâché.
 */
export async function holdExclusiveLock(path: string, holdMs: number): Promise<{ released: Promise<void> }> {
  const worker = new Worker(new URL('./sqlite-lock-worker.mjs', import.meta.url), { workerData: { path, holdMs } });
  const released = new Promise<void>((resolve, reject) => {
    worker.on('error', reject);
    worker.on('exit', () => resolve());
  });
  await new Promise<void>((resolve, reject) => {
    worker.once('message', () => resolve());
    worker.once('error', reject);
  });
  return { released };
}
