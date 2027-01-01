import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import type { PasswordHash } from '#crypto/password.js';
import type { Db } from '#db/connection.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { findRepository } from '#db/repos/repositories.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerClientSetupRoutes } from '#http/api/client-setup.js';
import { buildServer } from '#http/server.js';
import { repositoryClientSetup } from '#repos/client-setup.js';
import { FakeRandom } from '#test/fakes/random.js';
import { addRepository, emptyDatabase, repositoryOf } from '#test/helpers/client-setup.js';
import { testDeps } from '#test/helpers/deps.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// GET /api/v1/repos/:repo/client-setup (docs/06 §2) : repo:read sur le dépôt visé, dépôt hors portée
// indiscernable d'un dépôt inconnu, refus métier à code stable.

const ENDPOINTS = [{ name: 'principal', publicUrl: 'https://repo.example.com' }];
const clock = { now: () => new Date() };

let signer: TestSigner;
let db: Db;
let app: FastifyInstance;
let ids: () => string;

beforeAll(async () => {
  signer = await startTestSigner(clock);
  db = emptyDatabase();
  ids = createIdGenerator(clock, new FakeRandom('api-client-setup'));
  await addRepository(db, signer, repositoryOf('deb', { name: 'visible' }));
  await addRepository(db, signer, repositoryOf('deb', { name: 'interdit' }));
  await addRepository(db, signer, repositoryOf('rpm', { name: 'sans-motif', allowedNames: [] }));
  const access = createApiAccess({ db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const services = {
    clientSetup: (request: Parameters<typeof repositoryClientSetup>[1]) =>
      repositoryClientSetup({ db, endpoints: ENDPOINTS }, request),
  };
  app = await buildServer(testDeps(), {
    access,
    register: (instance) => registerClientSetupRoutes(instance, services),
  });
});

afterAll(async () => {
  await app.close();
  db.close();
  await signer.stop();
});

let accountCounter = 0;
/** Jeton d'un lecteur, global ou limité à un dépôt. */
function readerToken(scopes: string[], repoName?: string): string {
  accountCounter++;
  const now = Date.now();
  const accountId = ids();
  const username = `lecteur${accountCounter}`;
  createLocalAccount(db, { id: accountId, username, passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(db, { id: ids(), name: `groupe${accountCounter}`, breakGlass: false, now });
  const repoId = repoName === undefined ? null : (findRepository(db, repoName)?.id ?? null);
  ensureGroupRole(db, { id: ids(), localGroupId: groupId, role: 'reader', repoId, createdBy: 'system', now });
  addGroupMember(db, { groupId, accountId, addedBy: 'system', now });
  const deps = { recorder: new SqliteAuditLog(db), clock, newId: ids, actor: 'system' };
  return tx(db, (t) => createApiToken(t, deps, { username, name: 'CI', scopes, lifetimeMs: 86_400_000 })).token;
}

const get = (repo: string, query: string, token?: string) =>
  app.inject({
    method: 'GET',
    url: `/api/v1/repos/${repo}/client-setup${query}`,
    headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
  });

describe('GET /api/v1/repos/:repo/client-setup', () => {
  it('rend les instructions structurées à un lecteur du dépôt', async () => {
    const response = await get('visible', '?client=apt', readerToken(['repo:read'], 'visible'));
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      repo: 'visible',
      target: 'principal',
      channel: 'stable',
      client: 'apt',
      key: { path: '/usr/share/keyrings/lockmaster-visible-archive-keyring.asc' },
      files: [{ purpose: 'key' }, { purpose: 'pinning' }, { purpose: 'repository' }],
      warnings: [{ code: 'KEY_OUT_OF_BAND' }],
    });
  });

  it('exige un jeton (401) et la permission repo:read (403)', async () => {
    expect((await get('visible', '?client=apt')).statusCode).toBe(401);
    expect((await get('visible', '?client=apt', readerToken(['pkg:upload']))).statusCode).toBe(403);
  });

  it('ne distingue pas un dépôt hors portée d un dépôt inconnu', async () => {
    const tokens = [readerToken(['repo:read'], 'visible'), readerToken(['repo:read:visible'])];
    for (const token of tokens) {
      const forbidden = await get('interdit', '?client=apt', token);
      const unknown = await get('inconnu', '?client=apt', token);
      expect([forbidden.statusCode, unknown.statusCode]).toEqual([403, 403]);
      const { requestId: _first, ...forbiddenError } = forbidden.json().error;
      const { requestId: _second, ...unknownError } = unknown.json().error;
      expect(forbiddenError).toEqual(unknownError);
    }
  });

  it.each([
    ['client absent', ''],
    ['client inconnu', '?client=zypper'],
    ['client répété', '?client=apt&client=dnf'],
    ['paramètre inconnu', '?client=apt&trusted=yes'],
  ])('refuse une requête mal formée (400) : %s', async (_label, query) => {
    expect((await get('visible', query, readerToken(['repo:read']))).statusCode).toBe(400);
  });

  it.each([
    ['visible', '?client=dnf', 422, 'CLIENT_SETUP_CLIENT_MISMATCH'],
    ['visible', '?client=apt&channel=absent', 404, 'CHANNEL_NOT_FOUND'],
    ['visible', '?client=apt&target=absente', 404, 'TARGET_NOT_FOUND'],
    ['sans-motif', '?client=dnf', 409, 'CLIENT_SETUP_NOT_PINNED'],
  ])('refus métier de %s%s : %i %s', async (repo, query, status, code) => {
    const response = await get(repo, query, readerToken(['repo:read']));
    expect(response.statusCode).toBe(status);
    expect(response.json().error.code).toBe(code);
  });
});
