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
/** Toute écriture hors /api/v1 porte un jeton CSRF, ici celui d'avant la connexion (src/http/csrf.ts). */
const CSRF_TOKEN = 'a'.repeat(43);
const CSRF = [`Cookie: __Host-lockmaster_login=${CSRF_TOKEN}`, `X-CSRF-Token: ${CSRF_TOKEN}`];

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
    const started = await startRequest(postHeaders('/login', BODY.length, CSRF), registerLogin);
    vi.advanceTimersByTime(SHORT_DELAY_MS - 1);
    started.client.send(BODY);
    expect(await started.client.receive('ok')).toMatch(/^HTTP\/1\.1 200 /);
  });

  it('ne borne pas le traitement une fois le corps reçu', async () => {
    const { promise: release, resolve } = Promise.withResolvers<void>();
    const { promise: handling, resolve: entered } = Promise.withResolvers<void>();
    const started = await startRequest(postHeaders('/login', BODY.length, CSRF) + BODY, (instance) => {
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

// Node répond lui-même à ces requêtes, sans émettre `request` : le routeur et ses crochets ne les voient pas.
describe('requête à laquelle Node répond sans passer par le routeur', () => {
  const MAX_REQUESTS_PER_SOCKET = 1000;
  const getHealth = 'GET /healthz HTTP/1.1\r\nHost: lockmaster\r\n\r\n';

  async function connectTo(register: (instance: FastifyInstance) => void) {
    const deps = testDeps();
    app = await buildServer(deps, { access, register });
    const port = await listenOnLoopback(app);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    client = await connectRaw(port);
    return { client, logs: deps.logs };
  }

  async function expectCutAtShortDelay(started: StartedRequest): Promise<string> {
    vi.advanceTimersByTime(SHORT_DELAY_MS - 1);
    started.client.send('x');
    expect(started.logs.text()).not.toContain('http.body_timeout');
    vi.advanceTimersByTime(1);
    expect(started.logs.text()).toContain('http.body_timeout');
    return started.client.closed();
  }

  it('Expect inconnu : répond 417, puis coupe au délai court', async () => {
    const started = await connectTo(registerLogin);
    started.client.send(postHeaders('/login', 1000, ['Expect: inconnu']));
    await started.client.receive('HTTP/1.1 417 ');
    await expectCutAtShortDelay(started);
  });

  it('trop de requêtes sur la connexion : répond 503, puis coupe au délai court', async () => {
    const started = await connectTo(registerLogin);
    started.client.send(getHealth.repeat(MAX_REQUESTS_PER_SOCKET) + postHeaders('/login', 1000));
    await started.client.receive('HTTP/1.1 503 ');
    await expectCutAtShortDelay(started);
  });

  it('trop de requêtes sur la connexion : les réponses en attente arrivent toutes', async () => {
    const { promise: release, resolve } = Promise.withResolvers<void>();
    const started = await connectTo((instance) => {
      instance.get('/lente', { config: { public: true } }, async () => {
        await release;
        return 'ok';
      });
    });
    const dropped = once(app?.server ?? started.client.socket, 'dropRequest');
    const slow = getHealth.replace('/healthz', '/lente');
    started.client.send(slow + getHealth.repeat(MAX_REQUESTS_PER_SOCKET - 1) + postHeaders('/login', 1000));
    await dropped;
    vi.advanceTimersByTime(SHORT_DELAY_MS - 1);
    resolve();
    const received = await started.client.receive('HTTP/1.1 503 ');
    expect(received.match(/HTTP\/1\.1 200 /g)).toHaveLength(MAX_REQUESTS_PER_SOCKET);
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
