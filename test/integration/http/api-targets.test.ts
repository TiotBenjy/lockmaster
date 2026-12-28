import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { createApiServices } from '#cli/api-services.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { listJobs } from '#db/repos/jobs.js';
import { findRepository } from '#db/repos/repositories.js';
import type { Role } from '#db/schema.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerApiRoutes } from '#http/api/routes.js';
import { buildServer } from '#http/server.js';
import { publishChannel } from '#publish/service.js';
import { MemoryTarget } from '#test/fakes/memory-target.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { ingestDeps } from '#test/helpers/ingest.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Cibles par l'API (docs/06 §2) : lecture réservée à system:read, resynchronisation à repo:manage global
// (un rôle ou une portée limités à un dépôt ne suffisent pas), mise en file et auditée.

let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let ids: () => string;
const ENDPOINT = { name: 'local', kind: 'local' as const, publicUrl: 'http://depot.test/', verify: true };

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  ids = createIdGenerator({ now: () => new Date() }, new FakeRandom('api-targets'));
  await fx.addPackage('acme-outil', '1.0-1');
  await publishChannel(fx.deps([new MemoryTarget('local')]), fx.repoName, 'stable');
  const clock = { now: () => new Date() };
  const access = createApiAccess({ db: fx.db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const services = createApiServices({
    db: fx.db,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: ids,
    access,
    ingest: ingestDeps(fx),
    endpoints: [ENDPOINT],
    notifyJobs: () => undefined,
    uploadsPerPrincipal: 2,
  });
  app = await buildServer(testDeps(), { access, register: (instance) => registerApiRoutes(instance, services) });
});

afterEach(async () => {
  await app.close();
  fx.close();
});

let accountCounter = 0;
/** Jeton d'un compte au rôle donné (global, ou limité au dépôt de la fixture). */
function tokenFor(role: Role, scopes: string[], repoScoped = false): string {
  accountCounter++;
  const now = Date.now();
  const accountId = ids();
  const username = `compte${accountCounter}`;
  createLocalAccount(fx.db, { id: accountId, username, passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(fx.db, { id: ids(), name: `groupe${accountCounter}`, breakGlass: false, now });
  const repoId = repoScoped ? (findRepository(fx.db, fx.repoName)?.id ?? null) : null;
  ensureGroupRole(fx.db, { id: ids(), localGroupId: groupId, role, repoId, createdBy: 'system', now });
  addGroupMember(fx.db, { groupId, accountId, addedBy: 'system', now });
  const deps = { recorder: new SqliteAuditLog(fx.db), clock: { now: () => new Date() }, newId: ids, actor: 'system' };
  return tx(fx.db, (t) => createApiToken(t, deps, { username, name: 'CI', scopes, lifetimeMs: 86_400_000 })).token;
}

const get = (token: string) =>
  app.inject({ method: 'GET', url: '/api/v1/targets', headers: { authorization: `Bearer ${token}` } });
const resync = (token: string, name = 'local') =>
  app.inject({ method: 'POST', url: `/api/v1/targets/${name}/resync`, headers: { authorization: `Bearer ${token}` } });

describe('GET /api/v1/targets', () => {
  it('rend la génération active par canal à un auditeur', async () => {
    const response = await get(tokenFor('auditor', ['system:read']));
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      items: [{ name: 'local', channels: [{ repo: fx.repoName, channel: 'stable', activeGeneration: 1 }] }],
    });
  });

  it('refuse un déposant (403)', async () => {
    expect((await get(tokenFor('uploader', ['pkg:upload']))).statusCode).toBe(403);
  });
});

describe('POST /api/v1/targets/:name/resync', () => {
  it('met en file la resynchronisation pour un admin (202)', async () => {
    const response = await resync(tokenFor('admin', ['repo:manage']));
    expect(response.statusCode).toBe(202);
    expect(response.json()).toEqual({ queued: 1 });
    expect(listJobs(fx.db, 'publish.resync')).toHaveLength(1);
  });

  it('refuse un maintainer limité au dépôt et une portée limitée au dépôt (403)', async () => {
    expect((await resync(tokenFor('maintainer', ['repo:manage'], true))).statusCode).toBe(403);
    expect((await resync(tokenFor('admin', [`repo:manage:${fx.repoName}`]))).statusCode).toBe(403);
  });

  it('répond 404 pour une cible inconnue', async () => {
    expect((await resync(tokenFor('admin', ['repo:manage']), 'inconnue')).statusCode).toBe(404);
  });
});
