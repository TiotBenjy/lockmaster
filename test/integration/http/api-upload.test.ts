import { createHash } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SqliteAuditLog } from '#audit/sqlite-audit-log.js';
import { createApiAccess } from '#auth/api-access.js';
import { createApiToken } from '#auth/api-tokens.js';
import type { PasswordHash } from '#crypto/password.js';
import { createLocalAccount } from '#db/repos/accounts.js';
import { addGroupMember, ensureGroupRole, ensureLocalGroup } from '#db/repos/groups.js';
import { tx } from '#db/tx.js';
import { createIdGenerator } from '#domain/id.js';
import { registerPackageRoutes } from '#http/api/packages.js';
import { buildServer } from '#http/server.js';
import { ingestPackage } from '#pipeline/ingest.js';
import { FakeRandom } from '#test/fakes/random.js';
import { buildDeb, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { testDeps } from '#test/helpers/deps.js';
import { createPublishFixture, type PublishFixture } from '#test/helpers/publish.js';
import { startTestSigner, type TestSigner } from '#test/helpers/test-signer.js';

// Upload par l'API (docs/06 §1 et §2) : jeton Bearer seul (cookies ignorés), permission `pkg:upload`
// sur le dépôt visé, relue en base à chaque requête ; un dépôt inconnu répond comme un dépôt interdit.
// Corps brut en flux, refus métier rendus avec leur code stable et un message générique.

const NOW = new Date();
let signer: TestSigner;
let fx: PublishFixture;
let app: FastifyInstance;
let ids: () => string;
const MAX_UPLOAD = 1 << 20;

beforeAll(async () => {
  signer = await startTestSigner({ now: () => new Date() });
});
afterAll(() => signer.stop());

beforeEach(async () => {
  fx = await createPublishFixture(signer);
  await fx.createDebRepository('autre');
  ids = createIdGenerator({ now: () => NOW }, new FakeRandom('api-upload'));
  const clock = { now: () => new Date() };
  const access = createApiAccess({ db: fx.db, clock, maxDirectoryStalenessMs: 86_400_000 });
  const ingestDeps = {
    db: fx.db,
    blobs: fx.blobs,
    recorder: new SqliteAuditLog(fx.db),
    clock,
    newId: ids,
    maxUploadBytes: MAX_UPLOAD,
    approveWithoutScanForTests: false,
  };
  const services = {
    uploadPackage: (input: Parameters<typeof ingestPackage>[1]) => ingestPackage(ingestDeps, input),
    maxUploadBytes: MAX_UPLOAD,
    uploadsPerPrincipal: 2,
  };
  app = await buildServer(testDeps(), { access, register: (instance) => registerPackageRoutes(instance, services) });
});

afterEach(async () => {
  await app.close();
  fx.close();
});

/** Compte `ci` membre d'un groupe au rôle uploader global, et un jeton aux portées données. */
function tokenWith(scopes: string[], username = 'ci'): { token: string; id: string } {
  const accountId = ids();
  const now = NOW.getTime();
  createLocalAccount(fx.db, { id: accountId, username, passwordHash: 'scrypt$x' as PasswordHash, now });
  const groupId = ensureLocalGroup(fx.db, { id: ids(), name: `envoi-${username}`, breakGlass: false, now });
  ensureGroupRole(fx.db, {
    id: ids(),
    localGroupId: groupId,
    role: 'uploader',
    repoId: null,
    createdBy: 'system',
    now,
  });
  addGroupMember(fx.db, { groupId, accountId, addedBy: 'system', now });
  const deps = { recorder: new SqliteAuditLog(fx.db), clock: { now: () => NOW }, newId: ids, actor: 'system' };
  const input = { username, name: 'CI', scopes, lifetimeMs: 86_400_000 };
  const created = tx(fx.db, (t) => createApiToken(t, deps, input));
  return { token: created.token, id: created.id };
}

function deb(fields: Record<string, string> = {}): Uint8Array {
  return buildDeb({ control: { ...DEFAULT_CONTROL, Package: 'acme-app', Version: '1.0', ...fields } });
}

function put(
  token: string | null,
  body: Uint8Array,
  options: { repo?: string; headers?: Record<string, string> } = {},
) {
  const headers: Record<string, string> = { 'content-type': 'application/octet-stream', ...options.headers };
  if (token !== null) headers['authorization'] = `Bearer ${token}`;
  const url = `/api/v1/repos/${options.repo ?? fx.repoName}/packages`;
  return app.inject({ method: 'PUT', url, headers, payload: Buffer.from(body) });
}

/** Erreur rendue, sans son requestId (propre à chaque requête). */
function errorOf(response: { json(): unknown }): { code: string; message: string } {
  const { error } = response.json() as { error: { code: string; message: string } };
  return { code: error.code, message: error.message };
}

describe('authentification et autorisation', () => {
  it('refuse sans jeton, avec un jeton inconnu ou avec un cookie seul (401)', async () => {
    expect((await put(null, deb())).statusCode).toBe(401);
    expect((await put(`lkm_${'A'.repeat(43)}`, deb())).statusCode).toBe(401);
    const cookieOnly = await put(null, deb(), { headers: { cookie: '__Host-lockmaster=session' } });
    expect(cookieOnly.statusCode).toBe(401);
  });

  it('refuse un jeton sans la portée pkg:upload, ou limité à un autre dépôt (403)', async () => {
    const reader = tokenWith(['repo:read']);
    expect((await put(reader.token, deb())).statusCode).toBe(403);
    const other = tokenWith(['pkg:upload:autre'], 'ci2');
    expect((await put(other.token, deb())).statusCode).toBe(403);
  });

  it('répond pour un dépôt inconnu exactement comme pour un dépôt interdit', async () => {
    const { token } = tokenWith(['pkg:upload:autre']);
    const forbidden = await put(token, deb());
    const unknown = await put(token, deb(), { repo: 'inconnu' });
    expect(unknown.statusCode).toBe(forbidden.statusCode);
    expect(errorOf(unknown)).toEqual(errorOf(forbidden));
  });
});

describe('réception', () => {
  it('accepte un paquet (202), puis rend le même pour le même contenu (200)', async () => {
    const { token, id } = tokenWith([`pkg:upload:${fx.repoName}`]);
    const first = await put(token, deb());
    expect(first.statusCode).toBe(202);
    expect(first.json()).toMatchObject({ state: 'received' });
    const again = await put(token, deb());
    expect(again.statusCode).toBe(200);
    expect(again.json()).toEqual(first.json());
    const actor = fx.db.prepare("SELECT actor FROM audit_event WHERE action = 'pkg.upload'").get();
    expect(actor).toEqual({ actor: `token:${id}` });
  });

  it('rend les refus métier avec leur code stable et un message générique', async () => {
    const { token } = tokenWith(['pkg:upload']);
    await put(token, deb());
    const duplicate = await put(token, deb({ Description: 'autre contenu' }));
    expect(duplicate.statusCode).toBe(409);
    expect(errorOf(duplicate).code).toBe('PKG_DUPLICATE');
    const invalid = await put(token, new TextEncoder().encode('pas un paquet'));
    expect(invalid.statusCode).toBe(422);
    expect(errorOf(invalid)).toMatchObject({ code: 'PKG_INVALID', message: 'requête refusée' });
    const notOwned = await put(token, deb({ Package: 'openssl' }));
    expect(errorOf(notOwned).code).toBe('PKG_NAME_NOT_ALLOWED');
  });

  it('vérifie le hash annoncé : mal formé (400), différent (422)', async () => {
    const { token } = tokenWith(['pkg:upload']);
    const malformed = await put(token, deb(), { headers: { 'x-lockmaster-expected-sha256': 'abc' } });
    expect(malformed.statusCode).toBe(400);
    const other = createHash('sha256').update('autre').digest('hex');
    const mismatch = await put(token, deb(), { headers: { 'x-lockmaster-expected-sha256': other } });
    expect(mismatch.statusCode).toBe(422);
    expect(errorOf(mismatch).code).toBe('BLOB_HASH_MISMATCH');
  });

  it('refuse un corps plus gros que max_upload_bytes (413)', async () => {
    const { token } = tokenWith(['pkg:upload']);
    const response = await put(token, new Uint8Array(MAX_UPLOAD + 1));
    expect(response.statusCode).toBe(413);
  });

  it('refuse un type de contenu autre qu un corps brut (415)', async () => {
    const { token } = tokenWith(['pkg:upload']);
    const response = await app.inject({
      method: 'PUT',
      url: `/api/v1/repos/${fx.repoName}/packages`,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      payload: '{}',
    });
    expect(response.statusCode).toBe(415);
  });
});
