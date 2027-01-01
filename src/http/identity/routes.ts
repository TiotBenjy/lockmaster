import type { FastifyInstance } from 'fastify';
import type { IdentityService } from '#auth/identity/identity.types.js';
import { registerAccessRequestRoutes } from './access-requests.js';
import { registerAccountReads, registerAccountWrites, registerPasswordRoute } from './accounts.js';
import { registerGroupReads, registerGroupWrites } from './groups.js';
import { registerOwnTokenRoutes } from './own-tokens.js';

// Administration des identités (docs/06 §2) : lectures sous /api/v1, écritures sous /api/v1 (jeton) et sous /admin
// (session, avec jeton CSRF). Mêmes gestionnaires et même service pour les deux ; c'est le service qui réserve à la
// session ce qu'un jeton ne doit pas suffire à faire.

export function registerIdentityRoutes(app: FastifyInstance, identity: IdentityService): void {
  registerAccountReads(app, identity);
  registerGroupReads(app, identity);
  for (const prefix of ['/api/v1', '/admin']) {
    registerAccountWrites(app, prefix, identity);
    registerGroupWrites(app, prefix, identity);
  }
  registerPasswordRoute(app, identity);
  registerAccessRequestRoutes(app, identity);
  registerOwnTokenRoutes(app, identity);
}
