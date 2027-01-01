import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { isRepositoryName, MAX_REPOSITORY_NAME_LENGTH } from '#domain/repository-name.js';
import { sendError } from '../errors.js';
import type { ApiServices, RematchPage } from './types.js';

// Rapports du re-matching (docs/06 §2, docs/04 §5) : « nouveaux CVE bloquants dans le catalogue publié » et
// paquets publiés qui ne sont plus réévalués. Lecture seule. La permission sur un dépôt au moins suffit à la
// route (`anyRepo`) ; le service ne rend que les dépôts lisibles, au plus `limit` lignes (`truncated`).

/** Lignes au plus par réponse : une liste bornée, quelle que soit la taille du catalogue. */
const MAX_LIMIT = 200;
const DEFAULT_LIMIT = 50;
const reportQuery = z.strictObject({
  // Même règle que la création d'un dépôt : un nom qu'elle admet (« debian-12.5 ») se filtre.
  repo: z.string().max(MAX_REPOSITORY_NAME_LENGTH).refine(isRepositoryName, 'nom de dépôt invalide').optional(),
  limit: z.coerce.number().int().min(1).max(MAX_LIMIT).default(DEFAULT_LIMIT),
});

function page(query: z.infer<typeof reportQuery>): RematchPage {
  if (query.repo === undefined) return { limit: query.limit };
  return { repo: query.repo, limit: query.limit };
}

export function registerRematchRoutes(app: FastifyInstance, services: ApiServices): void {
  const config = { perm: 'repo:read', anyRepo: true } as const;
  app.get('/api/v1/rematch/escalations', { config }, async (request, reply) => {
    const query = reportQuery.safeParse(request.query);
    const principal = request.principal;
    if (!query.success || principal === null) return sendError(reply, request, 400);
    return services.rematchEscalations(principal, page(query.data));
  });
  app.get('/api/v1/rematch/failures', { config }, async (request, reply) => {
    const query = reportQuery.safeParse(request.query);
    const principal = request.principal;
    if (!query.success || principal === null) return sendError(reply, request, 400);
    return services.rematchFailures(principal, page(query.data));
  });
}
