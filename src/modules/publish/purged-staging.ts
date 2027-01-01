import { activeGenerationNumbers } from '#db/repos/retirement.js';
import type { PurgedChannel } from './purged-staging.types.js';
import { removeStaged, stagedDirectory } from './staging.js';
import type { PublishDeps } from './types.js';

// Staging des générations purgées par un retrait (docs/04 §5). Une génération purgée n'est plus jamais
// renvoyée ni réactivée, mais tant qu'une cible la sert encore comme active, la vérification HTTP compare ce
// qu'elle sert à son staging : le supprimer ferait signaler une fausse dérive. Il part donc quand plus
// aucune cible ne l'active, au retrait ou à une publication suivante du canal.

/** Supprime le staging des générations `numbers` (purgées) du canal qu'aucune cible n'active. */
export async function removeUnservedStaging(
  deps: Pick<PublishDeps, 'db' | 'stagingDir'>,
  channel: PurgedChannel,
  numbers: Iterable<number>,
): Promise<void> {
  const active = activeGenerationNumbers(deps.db, channel.channelId);
  for (const number of new Set(numbers)) {
    if (active.has(number)) continue;
    const directory = channel.publisher.generationDirectory(channel.repoName, channel.channelName, number);
    await removeStaged(stagedDirectory(deps.stagingDir, directory));
  }
}
