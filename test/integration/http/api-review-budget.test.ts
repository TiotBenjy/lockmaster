import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import { createApiServices } from '#cli/api-services.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { recordIndexCosts } from '#db/repos/index-costs.js';
import { addChannelEntry, findPackageById, insertPackage } from '#db/repos/packages.js';
import { listChannels } from '#db/repos/repositories.js';
import { putSetting } from '#db/repos/settings.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerApiRoutes } from '#http/api/routes.js';
import { buildServer } from '#http/server.js';
import { FakeRandom } from '#test/fakes/random.js';
import { testDeps } from '#test/helpers/deps.js';
import { addParsedPackage, apkPackage, insertFormatRepository } from '#test/helpers/format-repository.js';
import { ingestDeps } from '#test/helpers/ingest.js';
import { advancePackage, createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Approbation refusée par le budget du canal (docs/04 §3.1) : 409 et un code stable, sans détail interne.

const clock = { now: () => new Date() };
let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let token: string;

beforeAll(async () => {
  signer = await startTestSigner(clock);
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  const newId = createIdGenerator(clock, new FakeRandom('api-budget'));
  const recorder = new SqliteAuditLog(fx.db);
  const access = createApiAccess({ db: fx.db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const services = createApiServices({
    db: fx.db,
    recorder,
    clock,
    newId,
    access,
    ingest: ingestDeps(fx),
    endpoints: [],
    notifyJobs: () => undefined,
    uploadsPerPrincipal: 2,
  });
  app = await buildServer(testDeps(), { access, register: (instance) => registerApiRoutes(instance, services) });
  const now = Date.now();
  const accountId = newId();
  createLocalAccount(fx.db, { id: accountId, username: 'revue', passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(fx.db, { id: newId(), name: 'revue', breakGlass: false, now });
  const role = { id: newId(), localGroupId: groupId, role: 'maintainer' as const, repoId: null };
  ensureGroupRole(fx.db, { ...role, createdBy: 'system', now });
  addGroupMember(fx.db, { groupId, accountId, addedBy: 'system', now });
  // Les paquets de ce test n'ont pas de déposant.
  putSetting(fx.db, { key: 'review.allow_self_approval', value: '1', actor: null, now });
  const request = { username: 'revue', name: 'CI', scopes: ['review:decide'], lifetimeMs: 86_400_000 };
  token = tx(fx.db, (t) => createApiToken(t, { recorder, clock, newId, actor: 'system' }, request)).token;
});
afterEach(async () => {
  await app.close();
  fx.close();
});

it.each([
  ['CHANNEL_BUDGET_EXCEEDED', { 'apk-resolution': 4_194_304, 'apk-directoryless': 0 }],
  ['INDEX_COST_UNKNOWN', {}],
])('approbation refusée : 409 %s, le paquet reste en revue', async (code, listedCosts) => {
  const repo = insertFormatRepository(fx.db, 'apk');
  const channelId = listChannels(fx.db, repo.id)[0]?.id ?? '';
  const listed = addParsedPackage(fx.db, repo, await apkPackage([], { pkgname: 'acme-listed' }), 'approved');
  // La route n'accepte que des ULID, ce que ne sont pas les identifiants d'addParsedPackage.
  const id = '01KDH0000000000000000000PK';
  const parsed = await apkPackage([], { pkgname: 'acme-app' });
  tx(fx.db, (t) => {
    insertPackage(t, { id, repoId: repo.id, parsed, state: 'received', uploadedBy: null, now: Date.now() });
    advancePackage(t, id, 'pending_review', Date.now());
    addChannelEntry(t, channelId, listed, null, Date.now());
    recordIndexCosts(t, listed, listedCosts);
    recordIndexCosts(t, id, { 'apk-resolution': 1, 'apk-directoryless': 0 });
  });
  const response = await app.inject({
    method: 'POST',
    url: `/api/v1/packages/${id}/decisions`,
    headers: { authorization: `Bearer ${token}` },
    payload: { verdict: 'allow', reason: 'vérifié avec l équipe qui publie ce paquet' },
  });
  expect(response.statusCode).toBe(409);
  expect(response.body).toContain(code);
  expect(response.body).not.toContain('4194304');
  expect(findPackageById(fx.db, id)?.state).toBe('pending_review');
});
