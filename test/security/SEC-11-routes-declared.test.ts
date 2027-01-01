import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { registerApiRoutes } from '#http/api/routes.js';
import type { ApiServices } from '#http/api/types.js';
import { buildServer } from '#http/server.js';
import { testDeps } from '#test/helpers/deps.js';

// SEC-11 : le serveur refuse de démarrer si une route porte une permission à portée dépôt sans résolveur de
// ressource. Les routes réelles de l'API disent toutes quel dépôt elles visent, ou qu'elles sont globales.

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe('SEC-11 : déclaration des routes au démarrage', () => {
  it('refuse de démarrer sans résolveur', async () => {
    const register = (instance: FastifyInstance) => {
      instance.get('/api/v1/packages/:id', { config: { perm: 'repo:read' } }, async () => 'ok');
    };
    const outcome = await buildServer(testDeps(), { register }).then(() => 'démarré', String);
    expect(outcome).toMatch(/packages\/:id.*portée dépôt/);
  });

  it("les routes de l'API sont déclarées ; seul l'envoi de paquet a un corps long, seule la resynchronisation est globale", async () => {
    const longBody: string[] = [];
    const globalScope: string[] = [];
    app = await buildServer(testDeps(), {
      register: async (instance) => {
        instance.addHook('onRoute', ({ method, url, config }) => {
          if (config?.longBody === true) longBody.push(`${String(method)} ${url}`);
          if (config?.globalScope === true) globalScope.push(`${String(method)} ${url}`);
        });
        // Les services ne sont pas appelés : seules les déclarations comptent.
        await registerApiRoutes(instance, { uploadsPerPrincipal: 1 } as ApiServices);
      },
    });
    expect(longBody).toEqual(['PUT /api/v1/repos/:repo/packages', 'POST /api/v1/repos/:repo/packages']);
    expect(globalScope).toEqual(['POST /api/v1/targets/:name/resync']);
  });
});
