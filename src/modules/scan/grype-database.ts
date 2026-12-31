import { lstat, mkdir, open, readdir, readlink, rename, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { LockmasterError } from '#domain/errors.js';
import type { VulnDatabaseUpdater } from './feeds/types.js';
import { assertUsable } from './grype.js';
import type { GrypeDatabaseOptions } from './grype-database.types.js';
import { parseDbStatus } from './grype-output.js';
import { createGrypeRunner } from './grype-process.js';
import type { GrypeRunner, VulnDatabase } from './types.js';

// Mise à jour de la base Grype (docs/04 §6, SEC-15), appelée par le job feeds.refresh seulement. Grype
// télécharge dans une génération neuve (`gen-<32 hex>`), `grype db status` la vérifie hors réseau, puis le
// lien `current` bascule d'un seul `rename` : une analyse voit l'ancienne base ou la nouvelle, jamais un
// mélange en cours d'écriture. Tout échec supprime la génération neuve et garde la base en place.
// Les noms du dossier sont tous produits ici : aucun ne vient de Grype ni de l'extérieur.

const CURRENT = 'current';
const GENERATION = /^gen-[0-9a-f]{32}$/;
/** Lien temporaire laissé par une bascule interrompue entre `symlink` et `rename`. */
const PENDING_LINK = /^current\.next-[0-9a-f]{32}$/;

/** Dossier de la base installée, à donner comme `GrypeOptions.dbDir` au client d'analyse. */
export function currentDatabaseDir(rootDir: string): string {
  return join(rootDir, CURRENT);
}

const layoutInvalid = (reason: string) =>
  new LockmasterError('GRYPE_DB_LAYOUT_INVALID', `dossier de la base Grype inattendu (${reason})`);

export function createGrypeDatabaseUpdater(options: GrypeDatabaseOptions): VulnDatabaseUpdater {
  const runner = createGrypeRunner({ ...options, dbDir: options.rootDir });
  const randomHex = () => Buffer.from(options.random.bytes(16)).toString('hex');

  async function install(generation: string, previous: VulnDatabase | null, signal?: AbortSignal) {
    const cacheDir = join(options.rootDir, generation);
    const deadline = performance.now() + options.timeoutMs;
    await runner.run({ kind: 'db-update', cacheDir }, deadline, signal);
    const database = parseDbStatus(await runner.run({ kind: 'db-status', cacheDir }, deadline, signal));
    assertUsable(database, options);
    // Une base plus ancienne que celle en place viendrait d'une source rejouée ou altérée.
    const isRollback = previous !== null && database.builtAt < previous.builtAt;
    if (isRollback) throw new LockmasterError('GRYPE_DB_ROLLBACK', 'base Grype plus ancienne que celle en place');
    return database;
  }

  return {
    async update(signal) {
      if (signal?.aborted) throw new LockmasterError('GRYPE_ABORTED', 'mise à jour annulée');
      await mkdir(options.rootDir, { recursive: true, mode: 0o750 });
      const installed = await installedGeneration(options.rootDir);
      await removeGenerationsExcept(options.rootDir, installed);
      const previous = installed === null ? null : await builtDatabase(runner, options, installed, signal);
      const generation = `gen-${randomHex()}`;
      await mkdir(join(options.rootDir, generation), { mode: 0o750 });
      try {
        const database = await install(generation, previous, signal);
        await switchCurrent(options.rootDir, generation, randomHex());
        options.logger.info({
          event: 'grype.db_updated',
          schemaVersion: database.schemaVersion,
          builtAt: database.builtAt.toISOString(),
        });
      } catch (error) {
        await rm(join(options.rootDir, generation), { recursive: true, force: true });
        throw error;
      }
      // Une analyse lancée avant la bascule garde ses fichiers ouverts : supprimer l'ancienne base ne la gêne pas.
      await removeGenerationsExcept(options.rootDir, generation);
    },
  };
}

/** Génération désignée par `current`, ou null avant la première installation. */
async function installedGeneration(rootDir: string): Promise<string | null> {
  const link = currentDatabaseDir(rootDir);
  try {
    if (!(await lstat(link)).isSymbolicLink()) throw layoutInvalid('current doit être un lien');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
  const target = await readlink(link);
  if (!GENERATION.test(target)) throw layoutInvalid('current ne désigne pas une génération');
  return target;
}

/** Date de la base en place, sans exiger qu'elle soit encore fraîche ; null si elle est illisible. */
async function builtDatabase(
  runner: GrypeRunner,
  options: GrypeDatabaseOptions,
  generation: string,
  signal?: AbortSignal,
): Promise<VulnDatabase | null> {
  const cacheDir = join(options.rootDir, generation);
  try {
    const output = await runner.run({ kind: 'db-status', cacheDir }, performance.now() + options.timeoutMs, signal);
    return parseDbStatus(output);
  } catch (error) {
    if (signal?.aborted) throw error;
    return null;
  }
}

/** Supprime les générations et liens temporaires restants ; les autres fichiers ne sont pas touchés. */
async function removeGenerationsExcept(rootDir: string, kept: string | null): Promise<void> {
  for (const name of await readdir(rootDir)) {
    const isLeftover = (GENERATION.test(name) && name !== kept) || PENDING_LINK.test(name);
    if (isLeftover) await rm(join(rootDir, name), { recursive: true, force: true });
  }
}

/** `rename` remplace le lien lui-même, sans suivre l'ancien : la bascule est atomique. */
async function switchCurrent(rootDir: string, generation: string, suffix: string): Promise<void> {
  const pending = join(rootDir, `${CURRENT}.next-${suffix}`);
  await symlink(generation, pending);
  await rename(pending, currentDatabaseDir(rootDir));
  const directory = await open(rootDir, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}
