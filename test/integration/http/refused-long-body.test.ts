import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ApiAccess } from '#auth/api-access.types.js';
import { buildServer } from '#http/server.js';
import { testDeps } from '#test/helpers/deps.js';
import { connectRaw, listenOnLoopback, type RawClient } from '#test/helpers/raw-http.js';

// Corps long refusé en cours de lecture (taille, quota) : la réponse part alors que le reste du corps arrive encore,
// puis l'un des deux côtés ferme la connexion. Le délai court réarmé pour ce reste (docs/02 §3.6) ne doit jamais
// s'exécuter sur une connexion disparue : l'exception arrêterait tout le processus. Seuls setTimeout et
// clearTimeout sont simulés : les sockets restent réels.

const SHORT_DELAY_MS = 15_000;
const HEADERS = [
  'POST /api/v1/repos/debian/packages HTTP/1.1',
  'Host: lockmaster',
  'Authorization: Bearer valide',
  'Content-Type: application/octet-stream',
  'Transfer-Encoding: chunked',
];
/** En-têtes et premier morceau d'un corps dont la fin n'arrive jamais. */
const UNFINISHED_UPLOAD = `${HEADERS.join('\r\n')}\r\n\r\n5\r\nabcde\r\n`;

const access: ApiAccess = {
  authenticate: () => ({ kind: 'token', tokenId: 't', userId: 'u', scopes: [] }),
  allows: () => true,
  allowsSomewhere: () => false,
};

/** Laisse passer les événements des sockets et des flux. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 20; turn++) await new Promise((resolve) => setImmediate(resolve));
}

let app: FastifyInstance;
let client: RawClient;
let logs: ReturnType<typeof testDeps>['logs'];

beforeEach(async () => {
  const deps = testDeps();
  logs = deps.logs;
  app = await buildServer(deps, {
    access,
    register: (instance) => {
      instance.addContentTypeParser('application/octet-stream', (_request, payload, done) => done(null, payload));
      const config = { perm: 'pkg:upload', repoParam: 'repo', longBody: true } as const;
      // Comme l'écriture d'un blob trop gros : la lecture s'arrête au milieu du corps, ce qui ferme la requête, puis
      // la réponse attend la suppression du fichier temporaire.
      instance.post('/api/v1/repos/:repo/packages', { config }, async (request, reply) => {
        for await (const _chunk of request.body as AsyncIterable<Uint8Array>) break;
        await settle();
        return reply.code(413).send('trop gros');
      });
    },
  });
  const port = await listenOnLoopback(app);
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  client = await connectRaw(port);
});

afterEach(async () => {
  vi.useRealTimers();
  client.socket.destroy();
  await app.close();
});

describe('corps long refusé en cours de lecture', () => {
  it('le client qui reste est coupé au plus tard au délai court, sans exception', async () => {
    client.send(UNFINISHED_UPLOAD);
    await client.receive('HTTP/1.1 413 ');
    await settle();
    expect(() => vi.advanceTimersByTime(SHORT_DELAY_MS)).not.toThrow();
    expect(logs.text()).toContain('http.body_timeout');
    await client.closed();
  });

  it('le client qui part ne laisse aucun délai derrière lui', async () => {
    client.send(UNFINISHED_UPLOAD);
    await client.receive('HTTP/1.1 413 ');
    client.socket.destroy();
    await settle();
    expect(() => vi.advanceTimersByTime(SHORT_DELAY_MS)).not.toThrow();
    expect(logs.text()).not.toContain('http.body_timeout');
  });
});
