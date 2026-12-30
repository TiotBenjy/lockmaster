import type { Db } from '#db/connection.js';
import { allTargetGenerations } from '#db/repos/publication.js';
import type { TargetGenerationRecord } from '#db/repos/publication.types.js';
import { listChannels, listRepositories } from '#db/repos/repositories.js';
import type { ChannelOnTarget, TargetOverview } from './targets-overview.types.js';
import type { TargetEndpoint } from './verify.types.js';

// Vue d'ensemble des cibles de publication : pour chaque cible de la configuration, la génération
// servie par canal, sa dernière vérification HTTP et le dernier échec plus récent qu'elle.

function channelState(records: readonly TargetGenerationRecord[]): Omit<ChannelOnTarget, 'repo' | 'channel'> {
  // `records` est trié de la génération la plus récente à la plus ancienne.
  const active = records.find((record) => record.state === 'active');
  const activeNumber = active?.number ?? null;
  const failedAfterActive = records.find((record) => record.state === 'failed' && record.number > (activeNumber ?? 0));
  return {
    activeGeneration: activeNumber,
    verifiedAt: active?.verifiedAt ?? null,
    failedGeneration: failedAfterActive?.number ?? null,
    error: failedAfterActive?.error ?? null,
  };
}

export function targetsOverview(db: Db, endpoints: readonly TargetEndpoint[]): TargetOverview[] {
  const records = allTargetGenerations(db);
  const channels = listRepositories(db).flatMap((repo) =>
    listChannels(db, repo.id).map((channel) => ({ id: channel.id, repo: repo.name, channel: channel.name })),
  );
  return endpoints.map((endpoint) => {
    const onTarget = records.filter((record) => record.target === endpoint.name);
    const states: ChannelOnTarget[] = [];
    for (const channel of channels) {
      const channelRecords = onTarget.filter((record) => record.channelId === channel.id);
      if (channelRecords.length === 0) continue;
      states.push({ repo: channel.repo, channel: channel.channel, ...channelState(channelRecords) });
    }
    return {
      name: endpoint.name,
      kind: endpoint.kind,
      publicUrl: endpoint.publicUrl,
      verify: endpoint.verify,
      channels: states,
    };
  });
}
