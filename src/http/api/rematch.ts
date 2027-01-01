import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { sendError } from '../errors.js';
import type { ApiServices } from './types.js';

// Rapport « nouveaux CVE bloquants dans le catalogue publié » (docs/06 §2, docs/04 §5) : lecture seule. La
// permission sur un dépôt au moins suffit à la route (`anyRepo`) ; le service ne rend que les dépôts lisibles.

const REPO_NAME = /^[a-z0-9][a-z0-9-]{0,63}$/;
const escalationsQuery = z.strictObject({ repo: z.string().regex(REPO_NAME).optional() });

export function registerRematchRoutes(app: FastifyInstance, services: ApiServices): void {
  const config = { perm: 'repo:read', anyRepo: true } as const;
  app.get('/api/v1/rematch/escalations', { config }, async (request, reply) => {
    const query = escalationsQuery.safeParse(request.query);
    const principal = request.principal;
    if (!query.success || principal === null) return sendError(reply, request, 400);
    return { items: services.rematchEscalations(principal, query.data.repo) };
  });
}
