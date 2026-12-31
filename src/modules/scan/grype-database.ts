import { existsSync } from 'node:fs';
import { lstat, mkdir, open, readdir, readlink, rename, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { feedState, putFeedState } from '#db/repos/feeds.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { VulnDatabaseUpdater } from './feeds/types.js';
import { assertUsable } from './grype.js';
import type { GrypeDatabaseOptions } from './grype-database.types.js';
import { parseDbStatus } from './grype-output.js';
import { createGrypeRunner } from './grype-process.js';
import type { GrypeRunner, VulnDatabase } from './types.js';

// Mise à jour de la base Grype (docs/04 §6, SEC-15), appelée par le job grype.db_update seulement. Grype
// télécharge dans une génération neuve (`gen-<32 hex>`), `grype db status` la vérifie hors réseau, puis le
// lien `current` bascule d'un seul `rename` : une analyse voit l'ancienne base ou la nouvelle, jamais un
// mélange en cours d'écriture. Tout échec avant la bascule supprime la génération neuve et garde la base en
// place. La bascule est ensuite enregistrée (`feed_state` `grype` et audit) dans une transaction.
// Les noms du dossier sont tous produits ici : aucun ne vient de Grype ni de l'extérieur.

const CURRENT = 'current';
const GENERATION = /^gen-[0-9a-f]{32}$/;
/** Lien temporaire laissé par une bascule interrompue entre `symlink` et `rename`. */
const PENDING_LINK = /^current\.next-[0-9a-f]{32}$/;
/** Nom de la base dans `feed_state` et cible de son audit. */
export const GRYPE_FEED_NAME = 'grype';

/** Dossier de la base installée, à donner comme `GrypeOptions.dbDir` au client d'analyse. */
export function currentDatabaseDir(rootDir: string): string {
  return join(rootDir, CURRENT);
}

/** Vrai si une base a déjà été installée (lien `current` présent). */
export function isDatabaseInstalled(rootDir: string): boolean {
  return existsSync(currentDatabaseDir(rootDir));
}

/** Version enregistrée dans `feed_state` : schéma et date de construction, comme le nom des archives de Grype. */
function databaseVersion(database: VulnDatabase): string {
  return `${database.schemaVersion} ${database.builtAt.toISOString()}`;
}

/** `<schéma> <date ISO en UTC>`, tel qu'écrit par `databaseVersion`. */
const RECORDED_VERSION = /^v?[0-9.]+ ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z)$/;

/**
 * Date de construction relue dans `feed_state`, ou null si aucune base n'a encore été enregistrée. Une
 * valeur illisible fait échouer la mise à jour : l'ignorer supprimerait l'anti-retour.
 */
function recordedBuiltAt(version: string | null | undefined): Date | null {
  if (version === null || version === undefined) return null;
  const builtAt = new Date(RECORDED_VERSION.exec(version)?.[1] ?? '');
  if (Number.isNaN(builtAt.getTime())) {
    throw new LockmasterError('GRYPE_DB_STATE_INVALID', 'date de la base Grype enregistrée illisible');
  }
  return builtAt;
}

const layoutInvalid = (reason: string) =>
  new LockmasterError('GRYPE_DB_LAYOUT_INVALID', `dossier de la base Grype inattendu (${reason})`);

export function createGrypeDatabaseUpdater(options: GrypeDatabaseOptions): VulnDatabaseUpdater {
  const runner = createGrypeRunner({ ...options, dbDir: options.rootDir });
  const randomHex = () => Buffer.from(options.random.bytes(16)).toString('hex');

  /**
   * Plancher de l'anti-retour : la date de la base en place, et celle enregistrée à la dernière bascule
   * (sans quoi une base en place illisible laisserait passer n'importe quelle base).
   */
  async function rollbackFloor(installed: string | null, signal?: AbortSignal): Promise<Date | null> {
    const recorded = recordedBuiltAt(feedState(options.db, GRYPE_FEED_NAME)?.version);
    const current = installed === null ? null : await builtAt(runner, options, installed, signal);
    if (recorded === null) return current;
    if (current === null) return recorded;
    return current > recorded ? current : recorded;
  }

  async function install(generation: string, floor: Date | null, signal?: AbortSignal) {
    const cacheDir = join(options.rootDir, generation);
    const deadline = performance.now() + options.timeoutMs;
    await runner.run({ kind: 'db-update', cacheDir }, deadline, signal);
    const database = parseDbStatus(await runner.run({ kind: 'db-status', cacheDir }, deadline, signal));
    assertUsable(database, options);
    // Une base plus ancienne que celle en place viendrait d'une source rejouée ou altérée.
    const isRollback = floor !== null && database.builtAt < floor;
    if (isRollback) throw new LockmasterError('GRYPE_DB_ROLLBACK', 'base Grype plus ancienne que celle en place');
    return database;
  }

  function recordSwitch(database: VulnDatabase, generation: string): void {
    const now = options.clock.now().getTime();
    const version = databaseVersion(database);
    tx(options.db, (t) => {
      putFeedState(t, { name: GRYPE_FEED_NAME, version, fetchedAt: now, sha256: null });
      options.recorder.record(t, {
        at: now,
        actor: 'system',
        ip: null,
        action: 'feeds.refresh',
        target: GRYPE_FEED_NAME,
        details: { schemaVersion: database.schemaVersion, builtAt: database.builtAt.toISOString(), generation },
      });
    });
  }

  return {
    async update(signal) {
      if (signal?.aborted) throw new LockmasterError('GRYPE_ABORTED', 'mise à jour annulée');
      await mkdir(options.rootDir, { recursive: true, mode: 0o750 });
      const installed = await installedGeneration(options.rootDir);
      await removeGenerationsExcept(options.rootDir, installed);
      const floor = await rollbackFloor(installed, signal);
      const generation = `gen-${randomHex()}`;
      await mkdir(join(options.rootDir, generation), { mode: 0o750 });
      let database: VulnDatabase;
      try {
        database = await install(generation, floor, signal);
        await switchCurrent(options.rootDir, generation, randomHex());
      } catch (error) {
        await rm(join(options.rootDir, generation), { recursive: true, force: true });
        throw error;
      }
      // Après la bascule, la génération neuve est celle de `current` : elle n'est plus jamais supprimée ici.
      await fsyncDirectory(options.rootDir);
      recordSwitch(database, generation);
      options.logger.info({
        event: 'grype.db_updated',
        schemaVersion: database.schemaVersion,
        builtAt: database.builtAt.toISOString(),
      });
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
async function builtAt(
  runner: GrypeRunner,
  options: GrypeDatabaseOptions,
  generation: string,
  signal?: AbortSignal,
): Promise<Date | null> {
  const cacheDir = join(options.rootDir, generation);
  try {
    const output = await runner.run({ kind: 'db-status', cacheDir }, performance.now() + options.timeoutMs, signal);
    return parseDbStatus(output).builtAt;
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
}

/** Rend la bascule durable : le `rename` est écrit sur disque avant d'être enregistré en base. */
async function fsyncDirectory(rootDir: string): Promise<void> {
  const directory = await open(rootDir, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}
