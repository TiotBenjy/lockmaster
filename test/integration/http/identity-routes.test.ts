import type { FastifyInstance, InjectOptions } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { registerIdentityRoutes } from '#http/identity/routes.js';
import { DAY_MS, IdentityBench } from '#test/helpers/identity-bench.js';
import { bearerOf, identityServer, sessionHeaders } from '#test/helpers/identity-server.js';
import { testPassword } from '#test/helpers/secrets.js';

// Routes d'administration des identités (docs/06 §2) : API par jeton, écritures de l'interface par session.
// Qui a accès à chaque route est vérifié dans test/security/SEC-11-route-matrix.test.ts.

const ULID = '01J0000000000000000000000A';

let bench: IdentityBench;
let app: FastifyInstance;
let alice: string;
let bob: string;
let carol: string;
let api: Record<string, string>;
let web: Record<string, string>;

beforeEach(async () => {
  bench = new IdentityBench('routes-identites');
  bench.addRepository('R1', 'debian');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
  app = await identityServer(bench, (instance) => registerIdentityRoutes(instance, bench.service));
  api = bearerOf(bench, 'alice');
  web = sessionHeaders(bench, alice);
});
afterEach(async () => {
  await app.close();
  bench.close();
});

async function call(method: InjectOptions['method'], url: string, headers: Record<string, string>, payload?: object) {
  const options: InjectOptions = { method: method ?? 'GET', url, headers };
  if (payload !== undefined) options.payload = payload;
  const response = await app.inject(options);
  return { status: response.statusCode, body: response.body === '' ? null : response.json() };
}

const errorCode = (code: string) => ({ error: { code } });
const newGroup = async (name: string) => (await call('POST', '/admin/groups', web, { name })).body.id as string;

describe('comptes', () => {
  it('crée, lit, modifie et désactive, sans jamais rendre de secret', async () => {
    const password = testPassword();
    const created = await call('POST', '/admin/users', web, { username: 'dave', password, email: 'd@example.org' });
    expect(created).toMatchObject({ status: 201, body: { username: 'dave', roles: [], disabled: false } });
    const url = `/api/v1/users/${created.body.id}`;
    const writeUrl = `/admin/users/${created.body.id}`;
    const patched = await call('PATCH', writeUrl, web, { displayName: 'Dave' });
    expect(patched).toMatchObject({ status: 200, body: { displayName: 'Dave', email: 'd@example.org' } });
    expect((await call('PATCH', url, api, { disabled: true })).body).toMatchObject({ disabled: true });
    expect((await call('PATCH', writeUrl, web, { disabled: false })).body).toMatchObject({ disabled: false });
    const list = await call('GET', '/api/v1/users?limit=2', api);
    expect(list.body.items).toHaveLength(2);
    const next = await call('GET', `/api/v1/users?limit=2&cursor=${list.body.nextCursor}`, api);
    expect(next.body).toMatchObject({ items: [{ username: 'carol' }, { username: 'dave' }], nextCursor: null });
    const answers = JSON.stringify([created, patched, list, next]);
    expect(answers).not.toMatch(/scrypt|password|totpSecret|totp_secret/i);
    expect(answers).not.toContain(password);
  });

  it.each([
    ['champ inconnu', { username: 'x', password: 'x'.repeat(12), role: 'admin' }, 400],
    ['sans mot de passe', { username: 'x' }, 400],
    ['mot de passe court', { username: 'x', password: 'court' }, 422],
    ['nom déjà pris', { username: 'alice', password: 'x'.repeat(12) }, 409],
  ])('création refusée : %s', async (_label, body, status) => {
    expect((await call('POST', '/admin/users', web, body)).status).toBe(status);
  });

  it('profil et désactivation ne se mêlent pas ; un corps vide est refusé', async () => {
    const url = `/api/v1/users/${carol}`;
    expect((await call('PATCH', url, api, { disabled: true, email: 'x@example.org' })).status).toBe(400);
    expect((await call('PATCH', url, api, {})).status).toBe(400);
  });

  it('un compte inconnu donne 404, un identifiant mal formé 400', async () => {
    expect(await call('GET', `/api/v1/users/${ULID}`, api)).toMatchObject({ status: 404 });
    expect((await call('GET', '/api/v1/users/x', api)).status).toBe(400);
  });

  it('le mot de passe se change par une session, pas par un jeton', async () => {
    const body = { password: testPassword() };
    expect((await call('POST', `/api/v1/users/${carol}/password`, api, body)).status).toBe(404);
    expect((await call('POST', `/admin/users/${carol}/password`, web, body)).status).toBe(204);
    const refused = await call('POST', `/admin/users/${bob}/password`, web, body);
    expect(refused).toMatchObject({ status: 403, body: errorCode('ACCOUNT_PRIVILEGED') });
  });

  it('exige le jeton CSRF hors de l API', async () => {
    const { cookie = '' } = web;
    const refused = await call('PATCH', `/admin/users/${carol}`, { cookie }, { disabled: true });
    expect(refused).toMatchObject({ status: 403, body: errorCode('CSRF_INVALID') });
  });
});

describe('groupes, rôles et demandes', () => {
  it('un groupe ordinaire se compose sans attendre', async () => {
    const id = await newGroup('Intégration');
    expect((await call('POST', `/admin/groups/${id}/members`, web, { accountId: carol })).status).toBe(200);
    const binding = { group: { kind: 'local', id }, role: 'uploader', repo: 'debian' };
    expect(await call('POST', '/admin/group-roles', web, binding)).toMatchObject({ body: { status: 'applied' } });
    const members = await call('GET', `/api/v1/groups/${id}/members`, api);
    expect(members.body.items).toEqual([{ accountId: carol, username: 'carol', disabled: false }]);
    const roles = (await call('GET', '/api/v1/group-roles', api)).body.items;
    const own = roles.find((role: { group: { id: string } }) => role.group.id === id);
    expect(own).toMatchObject({ role: 'uploader', repoName: 'debian' });
    expect((await call('DELETE', `/admin/group-roles/${own.id}`, web)).status).toBe(200);
    expect((await call('DELETE', `/admin/groups/${id}/members/${carol}`, web)).status).toBe(200);
    expect((await call('PATCH', `/admin/groups/${id}`, web, { description: 'CI' })).body.description).toBe('CI');
    expect((await call('DELETE', `/admin/groups/${id}`, web)).status).toBe(200);
    expect((await call('GET', `/api/v1/groups/${id}`, api)).status).toBe(404);
  });

  it('un rôle admin : aucune route par jeton, 202 par session, appliqué par un autre admin', async () => {
    const id = await newGroup('Administration');
    const binding = { group: { kind: 'local', id }, role: 'admin', repo: null };
    expect((await call('POST', '/api/v1/group-roles', api, binding)).status).toBe(404);
    const pending = await call('POST', '/admin/group-roles', web, binding);
    expect(pending).toMatchObject({ status: 202, body: { status: 'pending', request: { mode: 'approval' } } });
    expect(JSON.stringify(pending.body)).not.toContain('tateDigest');

    const requestId = pending.body.request.id;
    const listed = await call('GET', '/api/v1/access-requests', api);
    expect(listed.body).toMatchObject({ soleAdministrator: false, items: [{ id: requestId, requestedBy: alice }] });
    const approveUrl = `/admin/access-requests/${requestId}/approve`;
    expect(await call('POST', approveUrl, web)).toMatchObject({ status: 403, body: errorCode('ACCESS_FOUR_EYES') });
    expect((await call('POST', approveUrl, sessionHeaders(bench, bob))).status).toBe(204);
    expect((await call('POST', approveUrl, sessionHeaders(bench, bob))).status).toBe(409);
    const applied = await call('GET', '/api/v1/access-requests?state=applied', api);
    expect(applied.body.items).toMatchObject([{ id: requestId, decidedBy: bob }]);
  });

  it('dit pourquoi un compte créé par un admin ne devient pas admin', async () => {
    const created = await call('POST', '/admin/users', web, { username: 'dave', password: testPassword() });
    const url = `/admin/groups/${bench.adminGroup()}/members`;
    const refused = await call('POST', url, web, { accountId: created.body.id });
    expect(refused).toMatchObject({ status: 409, body: errorCode('ACCOUNT_PASSWORD_KNOWN') });
    expect(refused.body).toMatchObject({ error: { accounts: ['dave'] } });
  });

  it('se rejette avec un motif, se retire par son auteur', async () => {
    const groupId = bench.adminGroup();
    const open = async () =>
      (await call('POST', `/admin/groups/${groupId}/members`, web, { accountId: carol })).body.request.id as string;
    const rejectUrl = `/admin/access-requests/${await open()}/reject`;
    const other = sessionHeaders(bench, bob);
    expect((await call('POST', rejectUrl, other, { reason: ' ' })).status).toBe(422);
    expect((await call('POST', rejectUrl, other, { reason: 'non justifié' })).status).toBe(204);
    expect((await call('POST', `/admin/access-requests/${await open()}/cancel`, web)).status).toBe(204);
  });
});

describe('jetons', () => {
  const body = { name: 'CI', scopes: ['repo:read:debian'], expiresInDays: 30 };

  beforeEach(() => bench.grant(carol, 'reader', 'R1'));

  it('chacun gère les siens par session ; la valeur n est montrée qu à la création', async () => {
    const own = sessionHeaders(bench, carol);
    const created = await call('POST', '/me/tokens', own, body);
    expect(created.status).toBe(201);
    expect(created.body).toMatchObject({ token: expect.stringMatching(/^lkm_/), expiresAt: bench.now() + 30 * DAY_MS });
    const list = await call('GET', '/me/tokens', own);
    expect(list.body.items).toMatchObject([{ id: created.body.id, name: 'CI' }]);
    expect(JSON.stringify(list.body)).not.toContain(created.body.token);
    expect((await call('GET', `/api/v1/users/${carol}/tokens`, api)).body.items).toHaveLength(1);

    const foreign = await call('DELETE', `/me/tokens/${created.body.id}`, web);
    const unknown = await call('DELETE', `/me/tokens/${ULID}`, web);
    expect([foreign.status, foreign.body.error.code]).toEqual([404, 'TOKEN_NOT_FOUND']);
    expect([unknown.status, unknown.body.error.code]).toEqual([404, 'TOKEN_NOT_FOUND']);
    expect((await call('DELETE', `/me/tokens/${created.body.id}`, own)).status).toBe(204);
    const byAdmin = await call('DELETE', `/api/v1/users/${carol}/tokens/${created.body.id}`, api);
    expect(byAdmin.status).toBe(409);
  });

  it.each([
    ['sans expiration', { expiresInDays: undefined }, 400],
    ['expiration de plus de 366 jours', { expiresInDays: 367 }, 400],
    ['sans portée', { scopes: [] }, 400],
    ['portée inconnue', { scopes: ['tout'] }, 422],
    ['portée non détenue', { scopes: ['user:manage'] }, 403],
    ['pour un autre compte', { username: 'alice' }, 400],
  ])('création refusée : %s', async (_label, patch, status) => {
    const refused = await call('POST', '/me/tokens', sessionHeaders(bench, carol), { ...body, ...patch });
    expect(refused.status).toBe(status);
  });
});
