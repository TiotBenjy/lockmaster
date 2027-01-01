import type { PublishedFormat } from './publisher.types.js';

// Types du nettoyage du staging des générations purgées. Le code est dans purged-staging.ts.

/** Canal dont on nettoie le staging, avec le publieur qui situe ses générations. */
export interface PurgedChannel {
  publisher: Pick<PublishedFormat, 'generationDirectory'>;
  channelId: string;
  repoName: string;
  channelName: string;
}
