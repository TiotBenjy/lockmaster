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
 * Générations des canaux du dépôt, purgées comprises, qui publient le contenu `artifact` : ce qu'un
 * retrait doit purger, republier et supprimer des cibles. Triées par canal puis numéro.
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
    .where('generation_entry.artifact', '=', artifact)
    .orderBy('channel.name')
    .orderBy('generation_entry.number');
  return all(db, query);
}
