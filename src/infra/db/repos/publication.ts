import type { Selectable } from 'kysely';
import type { Db } from '../connection.js';
import { all, first, qb, run } from '../query.js';
import type { GenerationTable, TargetGenerationTable } from '../schema.js';
import type { Tx } from '../tx.js';
import type {
  ActiveTargetGeneration,
  GenerationEntryRecord,
  GenerationRecord,
  GenerationState,
  NewGeneration,
  PublishableIdentity,
  PublishablePackage,
  TargetGenerationRecord,
  TargetGenerationState,
} from './publication.types.js';

// Accès aux tables de publication (ADR-0003). La base est la seule vérité : une génération y est
// enregistrée avec ses fichiers de paquets, puis son état est suivi sur chaque cible. Le publieur ne lit
// que des paquets `approved` (double vérification, docs/02 §3.1).

const IDENTITY_COLUMNS = [
  'package_version.id as id',
  'package_version.name as name',
  'package_version.version as version',
  'package_version.arch as arch',
  'artifact.sha256 as sha256',
  'artifact.size as size',
] as const;

const PACKAGE_COLUMNS = [
  ...IDENTITY_COLUMNS,
  'package_version.source_name as sourceName',
  'package_version.metadata as metadata',
  'artifact.sha512 as sha512',
  'artifact.sha1 as sha1',
  'artifact.md5 as md5',
] as const;

/** Paquets `approved` du canal. Un paquet d'un autre dépôt n'y entre pas, même par une ligne altérée. */
export function publishablePackages(db: Db, channelId: string): PublishablePackage[] {
  return all(db, approvedPackages(channelId).select(PACKAGE_COLUMNS));
}

/** Mêmes paquets, sans charger leurs métadonnées. */
export function publishableIdentities(db: Db, channelId: string): PublishableIdentity[] {
  return all(db, approvedPackages(channelId).select(IDENTITY_COLUMNS));
}

function approvedPackages(channelId: string) {
  return qb
    .selectFrom('channel_entry')
    .innerJoin('channel', 'channel.id', 'channel_entry.channel_id')
    .innerJoin('package_version', 'package_version.id', 'channel_entry.package_id')
    .innerJoin('artifact', 'artifact.sha256', 'package_version.artifact')
    .where('channel_entry.channel_id', '=', channelId)
    .where('package_version.state', '=', 'approved')
    .whereRef('package_version.repo_id', '=', 'channel.repo_id')
    .orderBy('package_version.id');
}

/** Paquets d'une génération enregistrée, pour reconstruire ses index (by-hash des générations suivantes). */
export function generationPackages(db: Db, channelId: string, number: number): PublishablePackage[] {
  return all(db, packagesOfGeneration(channelId, number).select(PACKAGE_COLUMNS));
}

/** Mêmes paquets, sans charger leurs métadonnées. */
export function generationIdentities(db: Db, channelId: string, number: number): PublishableIdentity[] {
  return all(db, packagesOfGeneration(channelId, number).select(IDENTITY_COLUMNS));
}

function packagesOfGeneration(channelId: string, number: number) {
  return qb
    .selectFrom('generation_entry')
    .innerJoin('channel', 'channel.id', 'generation_entry.channel_id')
    .innerJoin('package_version', (join) =>
      join
        .onRef('package_version.artifact', '=', 'generation_entry.artifact')
        .onRef('package_version.repo_id', '=', 'channel.repo_id'),
    )
    .innerJoin('artifact', 'artifact.sha256', 'package_version.artifact')
    .where('generation_entry.channel_id', '=', channelId)
    .where('generation_entry.number', '=', number)
    .orderBy('package_version.id');
}

/** Fichiers de paquets d'une génération (chemin publié, blob, taille), triés par chemin. */
export function generationEntries(db: Db, channelId: string, number: number): GenerationEntryRecord[] {
  const query = qb
    .selectFrom('generation_entry')
    .innerJoin('artifact', 'artifact.sha256', 'generation_entry.artifact')
    .select(['generation_entry.path as path', 'generation_entry.artifact as artifact', 'artifact.size as size'])
    .where('generation_entry.channel_id', '=', channelId)
    .where('generation_entry.number', '=', number)
    .orderBy('generation_entry.path');
  return all(db, query);
}

function toGeneration(row: Selectable<GenerationTable>): GenerationRecord {
  return {
    channelId: row.channel_id,
    number: row.number,
    createdAt: row.created_at,
    keyFingerprint: row.key_fingerprint,
    packageCount: row.package_count,
    manifestSha256: row.manifest_sha256,
    state: row.state,
    filesSha256: row.files_sha256,
  };
}

/** Générations non purgées d'un canal, de la plus récente à la plus ancienne. */
export function keptGenerations(db: Db, channelId: string): GenerationRecord[] {
  const query = qb
    .selectFrom('generation')
    .selectAll()
    .where('channel_id', '=', channelId)
    .where('state', '<>', 'purged')
    .orderBy('number', 'desc');
  return all(db, query).map(toGeneration);
}

/** Dernière génération construite du canal, même purgée depuis ; undefined si aucune. */
export function lastGeneration(db: Db, channelId: string): GenerationRecord | undefined {
  const query = qb
    .selectFrom('generation')
    .selectAll()
    .where('channel_id', '=', channelId)
    .orderBy('number', 'desc')
    .limit(1);
  const row = first(db, query);
  return row === undefined ? undefined : toGeneration(row);
}

/** Génération du canal, même purgée. */
export function findGeneration(db: Db, channelId: string, number: number): GenerationRecord | undefined {
  const query = qb
    .selectFrom('generation')
    .selectAll()
    .where('channel_id', '=', channelId)
    .where('number', '=', number);
  const row = first(db, query);
  return row === undefined ? undefined : toGeneration(row);
}

/** Numéro de la dernière génération du canal, purgées comprises (0 si aucune). */
export function lastGenerationNumber(db: Db, channelId: string): number {
  return lastGeneration(db, channelId)?.number ?? 0;
}

/** Enregistre une génération construite et vérifiée, avec ses fichiers de paquets. */
export function insertGeneration(t: Tx, generation: NewGeneration): void {
  const row = {
    channel_id: generation.channelId,
    number: generation.number,
    created_at: generation.createdAt,
    key_fingerprint: generation.keyFingerprint,
    package_count: generation.packageCount,
    manifest_sha256: generation.manifestSha256,
    state: 'built' as const,
    files_sha256: generation.filesSha256,
  };
  run(t, qb.insertInto('generation').values(row));
  for (const entry of generation.entries) {
    const entryRow = {
      channel_id: generation.channelId,
      number: generation.number,
      path: entry.path,
      artifact: entry.artifact,
    };
    run(t, qb.insertInto('generation_entry').values(entryRow));
  }
}

export function setGenerationState(t: Tx, channelId: string, number: number, state: GenerationState): void {
  const query = qb
    .updateTable('generation')
    .set({ state })
    .where('channel_id', '=', channelId)
    .where('number', '=', number);
  run(t, query);
}

/**
 * La génération `number` devient l'actuelle du canal ; l'ancienne active est conservée. Une génération
 * purgée entre-temps (retrait d'un paquet pendant son envoi) le reste : elle ne redevient jamais une cible
 * de rollback.
 */
export function activateGeneration(t: Tx, channelId: string, number: number): void {
  const retirePrevious = qb
    .updateTable('generation')
    .set({ state: 'retained' })
    .where('channel_id', '=', channelId)
    .where('state', '=', 'active')
    .where('number', '<>', number);
  run(t, retirePrevious);
  const activate = qb
    .updateTable('generation')
    .set({ state: 'active' })
    .where('channel_id', '=', channelId)
    .where('number', '=', number)
    .where('state', '<>', 'purged');
  run(t, activate);
  run(t, qb.updateTable('channel').set({ current_generation: number }).where('id', '=', channelId));
}

function toTargetGeneration(row: Selectable<TargetGenerationTable>): TargetGenerationRecord {
  return {
    target: row.target,
    channelId: row.channel_id,
    number: row.number,
    state: row.state,
    pushedAt: row.pushed_at,
    activatedAt: row.activated_at,
    verifiedAt: row.verified_at,
    error: row.error,
  };
}

/** États d'un canal sur une cible, de la génération la plus récente à la plus ancienne. */
export function targetGenerations(db: Db, target: string, channelId: string): TargetGenerationRecord[] {
  const query = qb
    .selectFrom('target_generation')
    .selectAll()
    .where('target', '=', target)
    .where('channel_id', '=', channelId)
    .orderBy('number', 'desc');
  return all(db, query).map(toTargetGeneration);
}

/** Vrai si la cible a déjà servi une génération, d'un canal quelconque, même ramassée depuis. */
export function hasServedGeneration(db: Db, target: string): boolean {
  const query = qb
    .selectFrom('target_generation')
    .select('number')
    .where('target', '=', target)
    .where('activated_at', 'is not', null)
    .limit(1);
  return first(db, query) !== undefined;
}

/** Tous les états connus, toutes cibles (API et CLI des cibles). */
export function allTargetGenerations(db: Db): TargetGenerationRecord[] {
  const query = qb
    .selectFrom('target_generation')
    .selectAll()
    .orderBy('target')
    .orderBy('channel_id')
    .orderBy('number', 'desc');
  return all(db, query).map(toTargetGeneration);
}

/** Envoi commencé : crée la ligne ou la remet en `pushing` (rejeu après un échec). */
export function markTargetPushing(t: Tx, target: string, channelId: string, number: number, at: number): void {
  const row = {
    target,
    channel_id: channelId,
    number,
    state: 'pushing' as const,
    pushed_at: at,
    activated_at: null,
    verified_at: null,
    error: null,
  };
  const query = qb
    .insertInto('target_generation')
    .values(row)
    .onConflict((conflict) =>
      conflict
        .columns(['target', 'channel_id', 'number'])
        .doUpdateSet({ state: 'pushing', pushed_at: at, error: null }),
    );
  run(t, query);
}

/** Bascule constatée : `number` devient active sur la cible, l'ancienne active devient `superseded`. */
export function markTargetActive(t: Tx, target: string, channelId: string, number: number, at: number): void {
  const supersedePrevious = qb
    .updateTable('target_generation')
    .set({ state: 'superseded' })
    .where('target', '=', target)
    .where('channel_id', '=', channelId)
    .where('state', '=', 'active')
    .where('number', '<>', number);
  run(t, supersedePrevious);
  setTargetState(t, target, channelId, number, 'active', { activated_at: at, error: null });
}

/** Échec sur la cible : seul le code d'erreur stable est gardé (jamais de détail système). */
export function markTargetFailed(t: Tx, target: string, channelId: string, number: number, code: string): void {
  setTargetState(t, target, channelId, number, 'failed', { error: code.slice(0, 128) });
}

/** Génération ramassée sur la cible. */
export function markTargetRemoved(t: Tx, target: string, channelId: string, number: number): void {
  setTargetState(t, target, channelId, number, 'removed', {});
}

export function recordVerification(t: Tx, target: string, channelId: string, number: number, at: number): void {
  const query = qb
    .updateTable('target_generation')
    .set({ verified_at: at })
    .where('target', '=', target)
    .where('channel_id', '=', channelId)
    .where('number', '=', number);
  run(t, query);
}

function setTargetState(
  t: Tx,
  target: string,
  channelId: string,
  number: number,
  state: TargetGenerationState,
  extra: { activated_at?: number; error?: string | null },
): void {
  const query = qb
    .updateTable('target_generation')
    .set({ state, ...extra })
    .where('target', '=', target)
    .where('channel_id', '=', channelId)
    .where('number', '=', number);
  run(t, query);
}

/** Fichier de paquet envoyé sur une cible (non-écrasement, ramassage). */
export function recordTargetFile(t: Tx, target: string, path: string, artifact: string, at: number): void {
  const query = qb
    .insertInto('target_file')
    .values({ target, path, artifact, pushed_at: at })
    .onConflict((conflict) => conflict.columns(['target', 'path']).doNothing());
  run(t, query);
}

/** Fichiers de paquets enregistrés sur une cible dont le chemin commence par `prefix`. */
export function targetFilesUnder(db: Db, target: string, prefix: string): { path: string; artifact: string }[] {
  const query = qb.selectFrom('target_file').select(['path', 'artifact']).where('target', '=', target).orderBy('path');
  // Filtre en JavaScript : un LIKE demanderait d'échapper % et _ du préfixe.
  return all(db, query).filter((row) => row.path.startsWith(prefix));
}

export function deleteTargetFile(t: Tx, target: string, path: string): void {
  run(t, qb.deleteFrom('target_file').where('target', '=', target).where('path', '=', path));
}

/** États d'une génération sur une cible qui la gardent sur disque (ramassage). */
const STATES_ON_TARGET: TargetGenerationState[] = ['pushing', 'active', 'superseded', 'failed'];

/**
 * Chemins de paquets encore référencés sur une cible : par une génération qu'elle garde, quel que soit
 * le canal, ou par un snapshot (M8). Dans une génération purgée, seuls les paquets encore `approved`
 * retiennent leur fichier : un retrait de sécurité (ADR-0003) libère le fichier du paquet retiré sans
 * libérer ceux des paquets sains de la même génération, et un snapshot d'une génération purgée par le
 * ramassage ordinaire garde ses paquets. Un paquet re-signé depuis (`resigned_since`) a changé de fichier : il
 * retient aussi les anciens, dérivés du même original.
 */
export function referencedPackagePaths(db: Db, target: string): Set<string> {
  const byTargetGenerations = qb
    .selectFrom('generation_entry')
    .innerJoin('target_generation', (join) =>
      join
        .onRef('target_generation.channel_id', '=', 'generation_entry.channel_id')
        .onRef('target_generation.number', '=', 'generation_entry.number'),
    )
    .innerJoin('generation', (join) =>
      join
        .onRef('generation.channel_id', '=', 'generation_entry.channel_id')
        .onRef('generation.number', '=', 'generation_entry.number'),
    )
    .innerJoin('channel', 'channel.id', 'generation_entry.channel_id')
    .leftJoin('package_version', (join) =>
      join
        .onRef('package_version.artifact', '=', 'generation_entry.artifact')
        .onRef('package_version.repo_id', '=', 'channel.repo_id'),
    )
    .innerJoin('artifact', 'artifact.sha256', 'generation_entry.artifact')
    .leftJoin('package_resignature', 'package_resignature.original', 'artifact.derived_from')
    .leftJoin('package_version as resigned_since', (join) =>
      join
        .onRef('resigned_since.id', '=', 'package_resignature.package_id')
        .onRef('resigned_since.repo_id', '=', 'channel.repo_id'),
    )
    .select('generation_entry.path')
    .distinct()
    .where('target_generation.target', '=', target)
    .where('target_generation.state', 'in', STATES_ON_TARGET)
    .where((eb) =>
      eb.or([
        eb('generation.state', '<>', 'purged'),
        eb('package_version.state', '=', 'approved'),
        eb('resigned_since.state', '=', 'approved'),
      ]),
    );
  const bySnapshots = qb
    .selectFrom('generation_entry')
    .innerJoin('snapshot', (join) =>
      join
        .onRef('snapshot.channel_id', '=', 'generation_entry.channel_id')
        .onRef('snapshot.number', '=', 'generation_entry.number'),
    )
    .innerJoin('generation', (join) =>
      join
        .onRef('generation.channel_id', '=', 'generation_entry.channel_id')
        .onRef('generation.number', '=', 'generation_entry.number'),
    )
    .innerJoin('channel', 'channel.id', 'generation_entry.channel_id')
    .leftJoin('package_version', (join) =>
      join
        .onRef('package_version.artifact', '=', 'generation_entry.artifact')
        .onRef('package_version.repo_id', '=', 'channel.repo_id'),
    )
    .innerJoin('artifact', 'artifact.sha256', 'generation_entry.artifact')
    .leftJoin('package_resignature', 'package_resignature.original', 'artifact.derived_from')
    .leftJoin('package_version as resigned_since', (join) =>
      join
        .onRef('resigned_since.id', '=', 'package_resignature.package_id')
        .onRef('resigned_since.repo_id', '=', 'channel.repo_id'),
    )
    .select('generation_entry.path')
    .distinct()
    .where((eb) =>
      eb.or([
        eb('generation.state', '<>', 'purged'),
        eb('package_version.state', '=', 'approved'),
        eb('resigned_since.state', '=', 'approved'),
      ]),
    );
  const paths = new Set<string>();
  for (const row of all(db, byTargetGenerations)) paths.add(row.path);
  for (const row of all(db, bySnapshots)) paths.add(row.path);
  return paths;
}

/** Générations actives sur une cible, par dépôt et canal (fichier d'état de la cible, dérive). */
export function activeGenerationsOnTarget(db: Db, target: string): ActiveTargetGeneration[] {
  return all(db, generationsOnTarget(target).where('target_generation.state', '=', 'active'));
}

/**
 * Générations en envoi ou en échec qui n'ont jamais été actives sur la cible : une partie de leurs liens a
 * pu basculer. Une génération déjà activée n'en est pas, même si sa resynchronisation vient d'échouer : son
 * lien la sert toujours et cette dérive doit rester signalée.
 */
export function unfinishedGenerationsOnTarget(db: Db, target: string): ActiveTargetGeneration[] {
  const query = generationsOnTarget(target)
    .where('target_generation.state', 'in', ['pushing', 'failed'])
    .where('target_generation.activated_at', 'is', null);
  return all(db, query);
}

function generationsOnTarget(target: string) {
  return qb
    .selectFrom('target_generation')
    .innerJoin('channel', 'channel.id', 'target_generation.channel_id')
    .innerJoin('repository', 'repository.id', 'channel.repo_id')
    .select([
      'repository.name as repo',
      'channel.name as suite',
      'channel.id as channelId',
      'target_generation.number as number',
    ])
    .where('target_generation.target', '=', target)
    .orderBy('repository.name')
    .orderBy('channel.name');
}

/** Noms des dépôts publics (sans authentification) : marqueurs private/public-repos/<repo>. */
export function publicRepositoryNames(db: Db): string[] {
  const query = qb.selectFrom('repository').select('name').where('require_auth', '=', 0).orderBy('name');
  return all(db, query).map((row) => row.name);
}

/**
 * Chemins de `entries` déjà enregistrés dans une génération non purgée du même dépôt (tous canaux) avec
 * un autre contenu. Deux versions qui ne diffèrent que par l'epoch ont le même chemin de pool : la
 * seconde ne peut pas être publiée (un fichier de paquet n'est jamais remplacé sur une cible).
 */
export function poolPathConflicts(
  db: Db,
  repoId: string,
  entries: readonly { path: string; artifact: string }[],
): string[] {
  if (entries.length === 0) return [];
  // Comparaison en JavaScript : lier un paramètre par chemin dépasserait la limite de variables de SQLite
  // (32 766) pour un grand canal et gèlerait sa publication.
  const query = qb
    .selectFrom('generation_entry')
    .innerJoin('channel', 'channel.id', 'generation_entry.channel_id')
    .innerJoin('generation', (join) =>
      join
        .onRef('generation.channel_id', '=', 'generation_entry.channel_id')
        .onRef('generation.number', '=', 'generation_entry.number'),
    )
    .select(['generation_entry.path as path', 'generation_entry.artifact as artifact'])
    .distinct()
    .where('channel.repo_id', '=', repoId)
    .where('generation.state', '<>', 'purged');
  const expected = new Map(entries.map((entry) => [entry.path, entry.artifact]));
  const conflicts = new Set<string>();
  for (const row of all(db, query)) {
    const artifact = expected.get(row.path);
    const isConflict = artifact !== undefined && artifact !== row.artifact;
    if (isConflict) conflicts.add(row.path);
  }
  return [...conflicts].sort();
}

/** Générations d'un canal restées en envoi ou en échec sur une cible, plus anciennes que `number`. */
export function abandonedGenerations(db: Db, target: string, channelId: string, number: number): number[] {
  const query = qb
    .selectFrom('target_generation')
    .select('number')
    .where('target', '=', target)
    .where('channel_id', '=', channelId)
    .where('state', 'in', ['pushing', 'failed'])
    .where('number', '<', number)
    .orderBy('number');
  return all(db, query).map((row) => row.number);
}
