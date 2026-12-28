import type { ApiServices } from '#http/api/types.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { requestTargetResync } from '#publish/requests.js';
import { targetsOverview } from '#publish/targets-overview.js';
import type { ApiServicesParts } from './api-services.types.js';

// Services de l'API /api/v1, assemblés pour `serve` (et les tests d'intégration de l'API).

export function createApiServices(parts: ApiServicesParts): ApiServices {
  const { db, recorder, clock, newId, access, endpoints } = parts;
  const targetNames = endpoints.map((endpoint) => endpoint.name);
  return {
    async uploadPackage(input) {
      const result = await ingestPackage(parts.ingest, input);
      // Un job de publication a pu être mis en file : l'exécuteur le prend sans attendre son prochain tour.
      parts.notifyJobs();
      return result;
    },
    stillAllowed(authorization, repoName) {
      const principal = access.authenticate(authorization);
      if (principal === null) return false;
      return access.allows(principal, 'pkg:upload', repoName);
    },
    maxUploadBytes: parts.ingest.maxUploadBytes,
    uploadsPerPrincipal: parts.uploadsPerPrincipal,
    listTargets: () => targetsOverview(db, endpoints),
    requestTargetResync(target, actor, ip) {
      const context = { actor, ip, now: clock.now().getTime(), newId };
      const queued = requestTargetResync(db, recorder, targetNames, target, context);
      parts.notifyJobs();
      return queued;
    },
  };
}
