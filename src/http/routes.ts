import type { FastifyInstance } from 'fastify';
import type { IdentityService } from '#auth/identity/identity.types.js';
import { registerApiRoutes } from './api/routes.js';
import type { ApiServices } from './api/types.js';
import { registerAuthRoutes } from './auth/routes.js';
import type { AuthRouteServices } from './auth/types.js';
import { registerIdentityRoutes } from './identity/routes.js';

/**
 * Toutes les routes de `serve`, hors sondes. Seul point d'enregistrement : test/security/SEC-11-route-matrix.test.ts
 * les relève ici et exige pour chacune la liste des rôles admis.
 */
export async function registerRoutes(
  app: FastifyInstance,
  services: { api: ApiServices; auth: AuthRouteServices; identity: IdentityService },
): Promise<void> {
  await registerApiRoutes(app, services.api);
  await registerAuthRoutes(app, services.auth);
  registerIdentityRoutes(app, services.identity);
}
