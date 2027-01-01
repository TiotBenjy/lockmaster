import { tmpdir } from 'node:os';
import { createDiskSpace } from '#storage/disk-space.js';

// Les tests qui lancent `serve` créent leur data_dir dans le dossier temporaire du système. Sous
// limits.min_free_disk_bytes (10 Gio par défaut), serve refuse les uploads en 503 (STORAGE_FULL) : les
// tests échouent alors comme si le code avait régressé. Mieux vaut le dire avant de les lancer.

const GIB = 1024 ** 3;
/** Valeur par défaut de limits.min_free_disk_bytes, que les installations de test ne changent pas. */
const MIN_FREE_BYTES = 10 * GIB;

export function assertTempSpace(directory: string, freeBytes: number): void {
  if (freeBytes >= MIN_FREE_BYTES) return;
  const freeGib = (freeBytes / GIB).toFixed(1);
  throw new Error(
    `${directory} n'a plus que ${freeGib} Gio libres sur les 10 exigés : serve refuserait les uploads en 503 ` +
      '(STORAGE_FULL). Libérer de la place, ou relancer avec TMPDIR sur un disque plus grand.',
  );
}

/** Appelé une fois par vitest avant les projets integration et e2e (`globalSetup`). */
export default async function checkTempSpace(): Promise<void> {
  const directory = tmpdir();
  assertTempSpace(directory, await createDiskSpace(directory).freeBytes());
}
