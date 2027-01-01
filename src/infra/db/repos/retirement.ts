import type { Db } from '../connection.js';
import { all, qb } from '../query.js';
import type { ArtifactPublication, PackageChannel } from './retirement.types.js';

// Lectures du retrait d'un paquet publié (docs/04 §5, ADR-0003) : où le paquet est présent, et quelles
// générations, purgées comprises, publient son contenu. Toujours bornées au dépôt du paquet.

/** Canaux du dépôt du paquet où il est présent, par nom. */
export function packageChannels(db: Db, packageId: string): PackageChannel[] {
  const query = qb
    .selectFrom('channel_entry')
    .innerJoin('channel', 'channel.id', 'channel_entry.channel_id')
    .innerJoin('package_version', 'package_version.id', 'channel_entry.package_id')
    .innerJoin('repository', 'repository.id', 'channel.repo_id')
    .select(['channel.id as channelId', 'channel.name as channelName', 'repository.name as repoName'])
    .where('channel_entry.package_id', '=', packageId)
    .whereRef('package_version.repo_id', '=', 'channel.repo_id')
    .orderBy('channel.name');
  return all(db, query);
}

/**
 * Fichiers successifs d'un même paquet, celui-ci compris : son original et tout ce qui en est re-signé. Un
 * paquet re-signé après sa publication change de fichier, et l'ancien est encore servi. Un `.deb` ou un `.apk`
 * n'est jamais re-signé : il est seul.
 */
export function artifactFamily(db: Db, artifact: string): Set<string> {
  const query = qb
    .withRecursive('family(sha256)', (cte) =>
      cte
        .selectFrom('artifact')
        .select('artifact.sha256')
        .where('artifact.sha256', '=', artifact)
        .union(
          cte
            .selectFrom('artifact')
            .innerJoin('family', (join) =>
              join.on((eb) =>
                eb.or([
                  eb('artifact.derived_from', '=', eb.ref('family.sha256')),
                  // De la version re-signée vers l'original.
                  eb(
                    'artifact.sha256',
                    '=',
                    eb
                      .selectFrom('artifact as known')
                      .select('known.derived_from')
                      .whereRef('known.sha256', '=', 'family.sha256'),
                  ),
                ]),
              ),
            )
            .select('artifact.sha256'),
        ),
    )
    .selectFrom('family')
    .select('family.sha256');
  return new Set(all(db, query).map((row) => row.sha256));
}

/**
 * Générations des canaux du dépôt, purgées comprises, qui publient le contenu `artifact` ou un autre fichier du
 * même paquet (`artifactFamily`) : ce qu'un retrait doit purger, republier et supprimer des cibles. Triées par
 * canal puis numéro.
 */
export function artifactPublications(db: Db, repoId: string, artifact: string): ArtifactPublication[] {
  const query = qb
    .selectFrom('generation_entry')
    .innerJoin('generation', (join) =>
      join
        .onRef('generation.channel_id', '=', 'generation_entry.channel_id')
        .onRef('generation.number', '=', 'generation_entry.number'),
    )
    .innerJoin('channel', 'channel.id', 'generation_entry.channel_id')
    .innerJoin('repository', 'repository.id', 'channel.repo_id')
    .select([
      'channel.id as channelId',
      'channel.name as channelName',
      'repository.name as repoName',
      'repository.format as repoFormat',
      'generation_entry.number as number',
      'generation.state as generationState',
      'generation_entry.path as path',
    ])
    .where('channel.repo_id', '=', repoId)
    .where('generation_entry.artifact', 'in', [...artifactFamily(db, artifact)])
    .orderBy('channel.name')
    .orderBy('generation_entry.number');
  return all(db, query);
}

/** Contenu connu sur la cible pour chacun des `paths` présents dans `target_file`. */
export function targetFileArtifacts(db: Db, target: string, paths: readonly string[]): Map<string, string> {
  if (paths.length === 0) return new Map();
  const query = qb
    .selectFrom('target_file')
    .select(['path', 'artifact'])
    .where('target', '=', target)
    .where('path', 'in', [...paths]);
  return new Map(all(db, query).map((row) => [row.path, row.artifact]));
}

/** Numéros des générations du canal actives sur au moins une cible : la vérification relit leur staging. */
export function activeGenerationNumbers(db: Db, channelId: string): Set<number> {
  const query = qb
    .selectFrom('target_generation')
    .select('number')
    .distinct()
    .where('channel_id', '=', channelId)
    .where('state', '=', 'active');
  return new Set(all(db, query).map((row) => row.number));
}

/** Générations purgées du canal encore présentes sur une cible (pas encore ramassées). */
export function purgedGenerationsOnTargets(db: Db, channelId: string): number[] {
  const query = qb
    .selectFrom('target_generation')
    .innerJoin('generation', (join) =>
      join
        .onRef('generation.channel_id', '=', 'target_generation.channel_id')
        .onRef('generation.number', '=', 'target_generation.number'),
    )
    .select('target_generation.number as number')
    .distinct()
    .where('target_generation.channel_id', '=', channelId)
    .where('generation.state', '=', 'purged')
    .where('target_generation.state', '<>', 'removed')
    .orderBy('target_generation.number');
  return all(db, query).map((row) => row.number);
}
