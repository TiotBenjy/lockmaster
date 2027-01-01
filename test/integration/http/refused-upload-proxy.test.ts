import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { ApiAccess } from '#auth/api-access.types.js';
import { LockmasterError } from '#domain/errors.js';
import { registerPackageRoutes } from '#http/api/packages.js';
import type { ApiServices } from '#http/api/types.js';
import { buildServer } from '#http/server.js';
import { type LogCapture, testConfig, testDeps } from '#test/helpers/deps.js';
import { connectRaw, listenOnLoopback, type RawClient } from '#test/helpers/raw-http.js';

// Envoi refusé en cours de lecture (taille, quota) derrière un proxy de confiance : abandonner le corps détache la
// connexion de la requête, et y relire l'adresse de l'appelant échouerait. Le refus garde son statut et sa trace.

const CLIENT_ADDRESS = '192.0.2.44';
const HEADERS = [
  'PUT /api/v1/repos/debian/packages HTTP/1.1',
  'Host: lockmaster',
  'Authorization: Bearer valide',
  'Content-Type: application/octet-stream',
  `X-Forwarded-For: ${CLIENT_ADDRESS}`,
  'Transfer-Encoding: chunked',
];
/** En-têtes et premier morceau d'un corps dont la fin n'arrive jamais. */
const UNFINISHED_UPLOAD = `${HEADERS.join('\r\n')}\r\n\r\n5\r\nabcde\r\n`;

const access: ApiAccess = {
  authenticate: () => ({ kind: 'token', tokenId: 'jeton-ci', userId: 'u', scopes: [] }),
  allows: () => true,
  allowsSomewhere: () => false,
};

let app: FastifyInstance;
let client: RawClient;
let logs: LogCapture;
/** Code du refus rendu par la réception. */
let refusalCode: string;

beforeEach(async () => {
  const services: Pick<ApiServices, 'uploadPackage' | 'stillAllowed' | 'maxUploadBytes' | 'uploadsPerPrincipal'> = {
    // Comme l'écriture d'un blob : la lecture s'arrête au milieu du corps, puis le refus est levé.
    uploadPackage: async ({ body }) => {
      for await (const _chunk of body) break;
      throw new LockmasterError(refusalCode, 'refusé');
    },
    stillAllowed: () => true,
    maxUploadBytes: 1024,
    uploadsPerPrincipal: 2,
  };
  const deps = testDeps(testConfig({ http: { trusted_proxies: ['127.0.0.1'] } }));
  logs = deps.logs;
  app = await buildServer(deps, {
    access,
    register: (instance) => registerPackageRoutes(instance, services as ApiServices),
  });
  client = await connectRaw(await listenOnLoopback(app));
});

afterEach(async () => {
  client.socket.destroy();
  await app.close();
});

describe('envoi refusé en cours de lecture, derrière un proxy de confiance', () => {
  it.each([
    ['BLOB_TOO_LARGE', 413],
    ['PKG_QUOTA_EXCEEDED', 429],
  ])('%s rend %i et laisse une trace avec l adresse de l appelant', async (code, status) => {
    refusalCode = code;
    client.send(UNFINISHED_UPLOAD);
    await expect(client.receive('HTTP/1.1 ')).resolves.toContain(`HTTP/1.1 ${status} `);
    const entry = logs.lines.find((line) => line['event'] === 'pkg.upload_rejected');
    expect(entry).toMatchObject({ code, tokenId: 'jeton-ci', repo: 'debian', ip: CLIENT_ADDRESS });
  });
});
