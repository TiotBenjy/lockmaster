import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import { sendError } from '../errors.js';
import type { ApiServices } from './types.js';

// Cibles de publication (docs/06 §2) : état par cible et canal, et resynchronisation complète d'une cible
// (nouveau miroir, cible restaurée), mise en file pour `serve`.

const paramsSchema = z.strictObject({ name: z.string().regex(/^[a-z0-9][a-z0-9-]{0,31}$/) });

export function registerTargetRoutes(app: FastifyInstance, services: ApiServices): void {
  app.get('/api/v1/targets', { config: { perm: 'system:read' } }, async () => ({ items: services.listTargets() }));

  // Une cible reçoit tous les dépôts : permission globale, une portée limitée à un dépôt ne suffit pas.
  const resync = { perm: 'repo:manage', globalScope: true } as const;
  app.post('/api/v1/targets/:name/resync', { config: resync }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const principal = request.principal;
    if (!params.success || principal === null) return sendError(reply, request, 404);
    try {
      const queued = services.requestTargetResync(params.data.name, `token:${principal.tokenId}`, request.ip);
      return reply.code(202).send({ queued });
    } catch (error) {
      if (error instanceof LockmasterError && error.code === 'TARGET_NOT_FOUND') return sendError(reply, request, 404);
      throw error;
    }
  });
}
