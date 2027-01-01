import { once } from 'node:events';
import type { FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ApiAccess } from '#auth/api-access.types.js';
import { buildServer } from '#http/server.js';
import { testDeps } from '#test/helpers/deps.js';
import { connectRaw, listenOnLoopback, postHeaders, type RawClient } from '#test/helpers/raw-http.js';

// Délai de réception du corps par type de requête (docs/02 §3.6) : 15 s pour une requête ordinaire, même
// si le client envoie un octet de temps en temps ; http.request_timeout pour une route `longBody`, une fois
// l'appelant autorisé. Seuls setTimeout et clearTimeout sont simulés : les sockets restent réels.

const SHORT_DELAY_MS = 15_000;
const BODY = '{"a":"bcdef"}';
const TOKEN = 'Authorization: Bearer valide';

const access: ApiAccess = {
  authenticate: (authorization) =>
    authorization === 'Bearer valide' ? { kind: 'token', tokenId: 't', userId: 'u', scopes: [] } : null,
  allows: (_principal, _permission, repoName) => repoName === 'debian',
  allowsSomewhere: () => false,
};

let app: FastifyInstance | undefined;
let client: RawClient | undefined;
afterEach(async () => {
  vi.useRealTimers();
  client?.socket.destroy();
  await app?.close();
  client = undefined;
  app = undefined;
});

interface StartedRequest {
  client: RawClient;
  logs: ReturnType<typeof testDeps>['logs'];
}

/** Démarre le serveur, envoie des en-têtes seuls et attend que le serveur ait commencé à les traiter. */
async function startRequest(headers: string, register: (instance: FastifyInstance) => void): Promise<StartedRequest> {
  const deps = testDeps();
  app = await buildServer(deps, { access, register });
  const port = await listenOnLoopback(app);
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  const started = once(app.server, 'request');
  client = await connectRaw(port);
  client.send(headers);
  await started;
  // Laisse passer les crochets onRequest (microtâches), dont l'autorisation.
  await new Promise((resolve) => setImmediate(resolve));
  return { client, logs: deps.logs };
}

function registerLogin(instance: FastifyInstance): void {
  instance.post('/login', { config: { public: true } }, async () => 'ok');
}

function registerUpload(instance: FastifyInstance): void {
  const config = { perm: 'pkg:upload', repoParam: 'repo', longBody: true } as const;
  instance.post('/api/v1/repos/:repo/packages', { config }, async () => 'reçu');
}

describe('requête ordinaire', () => {
  it('coupe après 15 s un client qui envoie un octet de temps en temps (408)', async () => {
    const started = await startRequest(postHeaders('/login', 1000), registerLogin);
    for (let elapsed = 0; elapsed < SHORT_DELAY_MS; elapsed += 5000) {
      started.client.send('x');
      vi.advanceTimersByTime(5000);
    }
    expect(await started.client.closed()).toMatch(/^HTTP\/1\.1 408 /);
    expect(started.logs.text()).toContain('http.body_timeout');
  });

  it('coupe de même sur une route inconnue (408)', async () => {
    const started = await startRequest(postHeaders('/absente', 1000), registerLogin);
    started.client.send('x');
    vi.advanceTimersByTime(SHORT_DELAY_MS);
    expect(await started.client.closed()).toMatch(/^HTTP\/1\.1 408 /);
  });

  it('laisse finir un corps reçu avant le délai', async () => {
    const started = await startRequest(postHeaders('/login', BODY.length), registerLogin);
    vi.advanceTimersByTime(SHORT_DELAY_MS - 1);
    started.client.send(BODY);
    expect(await started.client.receive('ok')).toMatch(/^HTTP\/1\.1 200 /);
  });

  it('ne borne pas le traitement une fois le corps reçu', async () => {
    const { promise: release, resolve } = Promise.withResolvers<void>();
    const { promise: handling, resolve: entered } = Promise.withResolvers<void>();
    const started = await startRequest(postHeaders('/login', BODY.length) + BODY, (instance) => {
      instance.post('/login', { config: { public: true } }, async () => {
        entered();
        await release;
        return 'ok';
      });
    });
    await handling;
    vi.advanceTimersByTime(10 * SHORT_DELAY_MS);
    resolve();
    expect(await started.client.receive('ok')).toMatch(/^HTTP\/1\.1 200 /);
  });

  it.each([
    ['URL mal encodée', '/%zz', '400'],
    ['route sans identifiants', '/api/v1/repos/debian/packages', '401'],
  ])('%s : la connexion ne survit pas à la réponse si le corps traîne', async (_label, path, status) => {
    const started = await startRequest(postHeaders(path, 1000), registerUpload);
    await started.client.receive(`HTTP/1.1 ${status} `);
    started.client.send('x');
    vi.advanceTimersByTime(SHORT_DELAY_MS);
    expect(await started.client.closed()).not.toContain(' 408 ');
  });
});

describe('route longBody', () => {
  it("garde le délai long pour l'appelant autorisé", async () => {
    const headers = postHeaders('/api/v1/repos/debian/packages', BODY.length, [TOKEN]);
    const started = await startRequest(headers, registerUpload);
    vi.advanceTimersByTime(20 * SHORT_DELAY_MS);
    started.client.send(BODY);
    expect(await started.client.receive('re')).toMatch(/^HTTP\/1\.1 200 /);
  });

  it("garde le délai court pour l'appelant refusé (403)", async () => {
    const headers = postHeaders('/api/v1/repos/autre/packages', 1000, [TOKEN]);
    const started = await startRequest(headers, registerUpload);
    await started.client.receive('HTTP/1.1 403 ');
    vi.advanceTimersByTime(SHORT_DELAY_MS);
    await started.client.closed();
  });
});
