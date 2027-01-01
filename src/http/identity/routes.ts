import type { FastifyInstance } from 'fastify';
import type { IdentityService } from '#auth/identity/identity.types.js';
import { registerAccessRequestRoutes } from './access-requests.js';
import {
  registerAccountChanges,
  registerAccountCreation,
  registerAccountReads,
  registerPasswordRoute,
} from './accounts.js';
import { registerGroupReads, registerGroupWrites } from './groups.js';
import { registerOwnTokenRoutes } from './own-tokens.js';

// Administration des identités (docs/06 §2) : lectures sous /api/v1, écritures sous /admin (session, avec jeton CSRF).
// Un jeton n'écrit que pour retirer un accès : désactiver un compte ordinaire, révoquer un jeton. C'est le service qui
// le garantit ; l'absence des autres routes sous /api/v1 ne fait que le montrer.

export function registerIdentityRoutes(app: FastifyInstance, identity: IdentityService): void {
  registerAccountReads(app, identity);
  registerGroupReads(app, identity);
  for (const prefix of ['/api/v1', '/admin']) registerAccountChanges(app, prefix, identity);
  registerAccountCreation(app, identity);
  registerGroupWrites(app, identity);
  registerPasswordRoute(app, identity);
  registerAccessRequestRoutes(app, identity);
  registerOwnTokenRoutes(app, identity);
}
