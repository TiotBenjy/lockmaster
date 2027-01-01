import { once } from 'node:events';
import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { createApiServices } from '#cli/api-services.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerApiRoutes } from '#http/api/routes.js';
import { buildServer } from '#http/server.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { ingestDeps } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { connectRaw, listenOnLoopback, type RawClient } from '#test/helpers/raw-http.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Envoi lent d'un paquet sur la vraie route (docs/02 §3.6) : l'appelant autorisé garde le délai long, un
// appelant sans jeton valide n'occupe pas la connexion. Seuls setTimeout et clearTimeout sont simulés : les
// sockets, la base et l'écriture du blob sont réels.

const SHORT_DELAY_MS = 15_000;
const CHUNKS = 6;
const INVALID_TOKEN = `lkm_${'A'.repeat(43)}`;
const clock = { now: () => new Date() };

let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let logs: ReturnType<typeof testDeps>['logs'];
let port: number;
let client: RawClient | undefined;

beforeAll(async () => {
  signer = await startTestSigner({ now: clock.now });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  const newId = createIdGenerator(clock, new FakeRandom('slow-upload'));
  const access = createApiAccess({ db: fx.db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const services = createApiServices({
    db: fx.db,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId,
    access,
    ingest: ingestDeps(fx, { newId }),
    endpoints: [],
    notifyJobs: () => undefined,
    uploadsPerPrincipal: 2,
  });
  const deps = testDeps();
  logs = deps.logs;
  app = await buildServer(deps, { access, register: (instance) => registerApiRoutes(instance, services) });
  port = await listenOnLoopback(app);
});

afterEach(async () => {
  vi.useRealTimers();
  client?.socket.destroy();
  await app.close();
  fx.close();
});

/** Jeton d'un compte au rôle uploader global. */
function uploadToken(): string {
  const newId = createIdGenerator(clock, new FakeRandom('slow-upload-compte'));
  const now = Date.now();
  const accountId = newId();
  createLocalAccount(fx.db, { id: accountId, username: 'ci', passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(fx.db, { id: newId(), name: 'envoi', breakGlass: false, now });
  const role = {
    id: newId(),
    localGroupId: groupId,
    role: 'uploader',
    repoId: null,
    createdBy: 'system',
    now,
  } as const;
  ensureGroupRole(fx.db, role);
  addGroupMember(fx.db, { groupId, accountId, addedBy: 'system', now });
  const deps = { recorder: new SqliteAuditLog(fx.db), clock, newId, actor: 'system' };
  const input = { username: 'ci', name: 'CI', scopes: ['pkg:upload'], lifetimeMs: 86_400_000 };
  return tx(fx.db, (t) => createApiToken(t, deps, input)).token;
}

/** Envoie les en-têtes d'un upload de `length` octets et attend que l'autorisation soit passée. */
async function startUpload(token: string, length: number): Promise<RawClient> {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  const started = once(app.server, 'request');
  client = await connectRaw(port);
  client.send(
    `PUT /api/v1/repos/${fx.repoName}/packages HTTP/1.1\r\nHost: lockmaster\r\nAuthorization: Bearer ${token}\r\n` +
      `Content-Type: application/octet-stream\r\nContent-Length: ${length}\r\n\r\n`,
  );
  await started;
  await new Promise((resolve) => setImmediate(resolve));
  return client;
}

/** Morceaux à envoyer un par un, à raison d'un par délai court. */
function slices(body: Buffer): string[] {
  const size = Math.ceil(body.length / CHUNKS);
  return Array.from({ length: CHUNKS }, (_, index) =>
    body.subarray(index * size, (index + 1) * size).toString('latin1'),
  );
}

const DEB = Buffer.from(buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Version: '1.0' } }));

describe('envoi lent sur PUT /api/v1/repos/:repo/packages', () => {
  it('aboutit (202) quand le corps dure plusieurs fois le délai court', async () => {
    const upload = await startUpload(uploadToken(), DEB.length);
    for (const slice of slices(DEB)) {
      vi.advanceTimersByTime(SHORT_DELAY_MS);
      upload.send(slice);
    }
    expect(await upload.receive('"state"')).toMatch(/^HTTP\/1\.1 202 /);
    expect(logs.text()).not.toContain('http.body_timeout');
  });

  it('sans jeton valide, refuse (401) et coupe la connexion au délai court', async () => {
    const upload = await startUpload(INVALID_TOKEN, DEB.length);
    expect(await upload.receive('"error"')).toMatch(/^HTTP\/1\.1 401 /);
    for (let elapsed = 0; elapsed < SHORT_DELAY_MS; elapsed += 5000) {
      expect(logs.text()).not.toContain('http.body_timeout');
      upload.send('x');
      vi.advanceTimersByTime(5000);
    }
    expect(logs.text()).toContain('http.body_timeout');
    await upload.closed();
  });
});
