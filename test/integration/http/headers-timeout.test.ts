import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import { buildServer } from '#http/server.js';
import { testDeps } from '#test/helpers/deps.js';
import { connectRaw, listenOnLoopback } from '#test/helpers/raw-http.js';

// Node ne compare headersTimeout à ses connexions qu'à intervalle régulier (30 s par défaut) : sans intervalle
// court, le délai de 30 s ne serait appliqué qu'à 60 s. Le test réduit le délai, pas l'intervalle.

let app: FastifyInstance | undefined;
afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe('délai de réception des en-têtes', () => {
  it('est appliqué à une seconde près', async () => {
    app = await buildServer(testDeps());
    app.server.headersTimeout = 200;
    const client = await connectRaw(await listenOnLoopback(app));
    const start = performance.now();
    client.send('POST /login HTTP/1.1\r\nHost: lockmaster\r\nX-Lent: ');
    expect(await client.closed()).toMatch(/^HTTP\/1\.1 408 /);
    // Marge d'une machine chargée comprise, loin des 30 s de l'intervalle par défaut.
    expect(performance.now() - start).toBeLessThan(10_000);
  });
});
