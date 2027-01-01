import type { FastifyInstance } from 'fastify';
import type { IdentityService } from '#auth/identity/identity.types.js';
import { sendError } from '../errors.js';
import { identityHandler } from './respond.js';
import { idParams, rejectBody, requestsQuery } from './schemas.js';

// Demandes à 4 yeux sur les droits (SEC-18) : lecture par l'API, décisions depuis une session seulement.

const READ = { config: { perm: 'user:manage', readAlternative: true } } as const;
const DECIDE = { config: { perm: 'user:manage' } } as const;

export function registerAccessRequestRoutes(app: FastifyInstance, identity: IdentityService): void {
  app.get('/api/v1/access-requests', READ, async (request, reply) => {
    const query = requestsQuery.safeParse(request.query);
    if (!query.success) return sendError(reply, request, 400);
    return identity.listRequests(query.data.state);
  });

  const decides = (decide: IdentityService['approve']) =>
    identityHandler((caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      decide(caller, params.data.id);
      return reply.code(204).send();
    });
  app.post('/admin/access-requests/:id/approve', DECIDE, decides(identity.approve));
  app.post('/admin/access-requests/:id/cancel', DECIDE, decides(identity.cancel));
  app.post(
    '/admin/access-requests/:id/reject',
    DECIDE,
    identityHandler((caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      const body = rejectBody.safeParse(request.body);
      if (!params.success || !body.success) return sendError(reply, request, 400);
      identity.reject(caller, params.data.id, body.data.reason);
      return reply.code(204).send();
    }),
  );
}
