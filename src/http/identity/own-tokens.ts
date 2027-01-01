import type { FastifyInstance } from 'fastify';
import type { IdentityService } from '#auth/identity/identity.types.js';
import { sendError } from '../errors.js';
import { identityHandler } from './respond.js';
import { idParams, newTokenBody } from './schemas.js';

// Jetons d'API de l'appelant, hors de /api/v1 : un jeton ne peut ainsi ni en créer un autre ni se prolonger (SEC-08).

const OWN = { config: { anySession: true } } as const;

export function registerOwnTokenRoutes(app: FastifyInstance, identity: IdentityService): void {
  app.get(
    '/me/tokens',
    OWN,
    identityHandler((caller) => ({ items: identity.ownTokens(caller) })),
  );
  app.post(
    '/me/tokens',
    OWN,
    identityHandler((caller, request, reply) => {
      const body = newTokenBody.safeParse(request.body);
      if (!body.success) return sendError(reply, request, 400);
      // Seule réponse qui porte la valeur du jeton : aucun cache ne doit la garder.
      reply.header('cache-control', 'no-store');
      return reply.code(201).send(identity.createOwnToken(caller, body.data));
    }),
  );
  app.delete(
    '/me/tokens/:id',
    OWN,
    identityHandler((caller, request, reply) => {
      const params = idParams.safeParse(request.params);
      if (!params.success) return sendError(reply, request, 400);
      identity.revokeOwnToken(caller, params.data.id);
      return reply.code(204).send();
    }),
  );
}
