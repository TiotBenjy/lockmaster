import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import { sendError } from '../errors.js';
import type { ClientSetupServices } from './client-setup.types.js';

// Configuration client d'un dépôt (docs/06 §2) : `GET /api/v1/repos/:repo/client-setup?client=apt|dnf|apk`.
// Un dépôt hors de la portée de l'appelant et un dépôt inconnu donnent le même 403, rendu par le contrôle
// d'accès avant ce gestionnaire.

const paramsSchema = z.strictObject({ repo: z.string().min(1).max(64) });
const querySchema = z.strictObject({
  client: z.enum(['apt', 'dnf', 'apk']),
  channel: z.string().min(1).max(32).optional(),
  target: z.string().min(1).max(32).optional(),
});

/** Statut HTTP des refus métier ; toute autre erreur reste une erreur interne générique. */
const CLIENT_SETUP_ERRORS: Readonly<Record<string, number>> = {
  REPO_NOT_FOUND: 404,
  CHANNEL_NOT_FOUND: 404,
  TARGET_NOT_FOUND: 404,
  CLIENT_SETUP_KEY_UNAVAILABLE: 409,
  CLIENT_SETUP_NO_TARGET: 409,
  CLIENT_SETUP_NOT_PINNED: 409,
  CLIENT_SETUP_URL_INVALID: 409,
  REPO_DISTRO_UNSUPPORTED: 409,
  REPO_ORIGIN_RESERVED: 409,
  CLIENT_SETUP_CLIENT_MISMATCH: 422,
};

export function registerClientSetupRoutes(app: FastifyInstance, services: ClientSetupServices): void {
  const config = { perm: 'repo:read', repoParam: 'repo' } as const;
  app.get('/api/v1/repos/:repo/client-setup', { config }, async (request, reply) => {
    const params = paramsSchema.safeParse(request.params);
    const query = querySchema.safeParse(request.query);
    if (!params.success || !query.success) return sendError(reply, request, 400);
    try {
      return await services.clientSetup({ repoName: params.data.repo, ...query.data });
    } catch (error) {
      if (!(error instanceof LockmasterError)) throw error;
      const status = CLIENT_SETUP_ERRORS[error.code];
      if (status === undefined) throw error;
      return sendError(reply, request, status, error.code);
    }
  });
}
