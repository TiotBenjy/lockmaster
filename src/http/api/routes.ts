import type { FastifyInstance } from 'fastify';
import { registerClientSetupRoutes } from './client-setup.js';
import { registerPackageRoutes } from './packages.js';
import { registerRematchRoutes } from './rematch.js';
import { registerReviewRoutes } from './review.js';
import { registerTargetRoutes } from './targets.js';
import type { ApiServices } from './types.js';

// Routes de l'API /api/v1 (docs/06 §2), chacune avec sa permission déclarée (invariant 7).

export async function registerApiRoutes(app: FastifyInstance, services: ApiServices): Promise<void> {
  // Contexte encapsulé : l'analyseur de corps brut des uploads ne s'applique qu'à ces routes.
  await app.register(async (api) => registerPackageRoutes(api, services));
  registerTargetRoutes(app, services);
  registerReviewRoutes(app, services);
  registerRematchRoutes(app, services);
  registerClientSetupRoutes(app, services);
}
