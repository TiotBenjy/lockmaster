import type { FastifyInstance } from 'fastify';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { PERMISSIONS } from '#auth/permissions.js';
import { createWebAccess } from '#auth/web-access.js';
import { tx } from '#db/tx.js';
import { buildServer } from '#http/server.js';
import { SESSION_POLICY } from './auth-bench.js';
import { testDeps } from './deps.js';
import { DAY_MS, type IdentityBench } from './identity-bench.js';

// Serveur HTTP réel au-dessus du banc d'identité : vrais contrôles d'accès de l'API et de l'interface web.

export const STALENESS_MS = 3 * DAY_MS;

export async function identityServer(
  bench: IdentityBench,
  register: (instance: FastifyInstance) => void | Promise<void>,
): Promise<FastifyInstance> {
  const { db, clock } = bench;
  return buildServer(testDeps(), {
    access: createApiAccess({ db, clock, maxDirectoryStalenessMs: STALENESS_MS }),
    webAccess: createWebAccess({ db, clock, sessions: SESSION_POLICY, mfaRequiredRoles: ['admin', 'maintainer'] }),
    register,
  });
}

/** Jeton aux portées données (toutes par défaut) : ses droits sont alors exactement ceux des rôles du compte. */
export function bearerOf(
  bench: IdentityBench,
  username: string,
  scopes: readonly string[] = PERMISSIONS,
): { authorization: string } {
  const { recorder, clock, newId } = bench;
  const input = { username, name: 'test', scopes: [...scopes], lifetimeMs: DAY_MS };
  const created = tx(bench.db, (t) => createApiToken(t, { recorder, clock, newId, actor: 'system' }, input));
  return { authorization: `Bearer ${created.token}` };
}

/** En-têtes d'une session au second facteur validé, jeton CSRF compris. */
export function sessionHeaders(bench: IdentityBench, accountId: string): Record<string, string> {
  const { cookie } = bench.openSession(accountId, { mfaMethod: 'totp' });
  const access = createWebAccess({ db: bench.db, clock: bench.clock, sessions: SESSION_POLICY, mfaRequiredRoles: [] });
  const principal = access.authenticate(cookie);
  if (principal === null) throw new Error('session de test refusée');
  return { cookie, 'x-csrf-token': principal.csrfToken };
}
