import type { ApiPrincipal } from '#auth/api-tokens.types.js';
import type { Permission } from '#auth/permissions.js';
import { tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { ApiServices, RematchPage } from '#http/api/types.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { listRematchEscalations, listRematchFailures } from '#pipeline/rematch-report.js';
import type { RematchReportQuery } from '#pipeline/rematch-report.types.js';
import { decidePackage, packageRepository, reviewQueue } from '#pipeline/review.js';
import { createWaiver, listWaiverViews, revokeWaiverById, waiverRepository } from '#pipeline/waivers.js';
import { requestTargetResync } from '#publish/requests.js';
import { targetsOverview } from '#publish/targets-overview.js';
import { repositoryClientSetup } from '#repos/client-setup.js';
import type { ApiServicesParts } from './api-services.types.js';

// Services de l'API /api/v1, assemblés pour `serve` (et les tests d'intégration de l'API).

function authorOf(principal: ApiPrincipal, ip: string | null) {
  return { accountId: principal.userId, actor: `token:${principal.tokenId}`, ip };
}

export function createApiServices(parts: ApiServicesParts): ApiServices {
  const { db, recorder, clock, newId, access, endpoints } = parts;
  /** Dépôts lisibles par ce jeton, restreints au dépôt demandé s'il y en a un. */
  function rematchQuery(principal: ApiPrincipal, page: RematchPage): RematchReportQuery {
    const canSee = (repoName: string) => access.allows(principal, 'repo:read', repoName);
    if (page.repo === undefined) return { canSee, limit: page.limit };
    return { canSee, repo: page.repo, limit: page.limit };
  }
  const targetNames = endpoints.map((endpoint) => endpoint.name);
  const now = () => clock.now().getTime();
  /** Écriture permise sur ce dépôt (null : globale), ou lecture globale de supervision (docs/06 §1). */
  function canRead(principal: ApiPrincipal, permission: Permission, repoName: string | null): boolean {
    return access.allows(principal, permission, repoName) || access.allows(principal, 'system:read', null);
  }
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
    clientSetup: (request) => repositoryClientSetup({ db, endpoints }, request),
    listTargets: () => targetsOverview(db, endpoints),
    requestTargetResync(target, actor, ip) {
      const context = { actor, ip, now: clock.now().getTime(), newId };
      const queued = requestTargetResync(db, recorder, targetNames, target, context);
      parts.notifyJobs();
      return queued;
    },
    reviewQueue(principal, query) {
      const canSee = (repoName: string) => canRead(principal, 'review:decide', repoName);
      return reviewQueue(db, { ...query, now: now(), canSee });
    },
    packageRepository: (packageId) => packageRepository(db, packageId),
    decidePackage(principal, ip, input) {
      // Une exception jointe à la décision exige aussi waiver:manage sur le dépôt du paquet.
      const repoName = packageRepository(db, input.packageId);
      const mayCreateWaiver = repoName !== undefined && access.allows(principal, 'waiver:manage', repoName);
      if (input.waiver !== undefined && !mayCreateWaiver) {
        throw new LockmasterError('ACCESS_DENIED', 'waiver:manage requis pour joindre une exception');
      }
      const result = decidePackage({ db, recorder, newId }, { ...input, author: authorOf(principal, ip), now: now() });
      // Une approbation met en file la publication du canal d'entrée.
      if (result.state === 'approved') parts.notifyJobs();
      return result;
    },
    listWaivers(principal) {
      return listWaiverViews(db, now(), (repoName) => canRead(principal, 'waiver:manage', repoName));
    },
    createWaiver(principal, ip, request) {
      // Portée lue dans le corps : le crochet d'autorisation n'a vérifié la permission que sur un dépôt au moins.
      if (!access.allows(principal, 'waiver:manage', request.repoName)) {
        throw new LockmasterError('ACCESS_DENIED', 'waiver:manage requis sur ce périmètre');
      }
      const at = now();
      const waiver = tx(db, (t) => createWaiver(t, { recorder, newId }, request, authorOf(principal, ip), at));
      const { id, vulnId, packageName, reason, createdBy, expiresAt, revokedAt } = waiver;
      return { id, vulnId, packageName, repo: request.repoName, reason, createdBy, expiresAt, revokedAt, active: true };
    },
    waiverRepository: (id) => waiverRepository(db, id),
    revokeWaiver(principal, ip, id) {
      const at = now();
      tx(db, (t) => revokeWaiverById(t, { recorder, newId }, id, authorOf(principal, ip), at));
    },
    rematchEscalations(principal, page) {
      return listRematchEscalations(db, rematchQuery(principal, page));
    },
    rematchFailures(principal, page) {
      return listRematchFailures(db, rematchQuery(principal, page));
    },
  };
}
