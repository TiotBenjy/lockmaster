import { describe, expect, it } from 'vitest';
import { PERMISSIONS, type Permission } from '#auth/permissions.js';
import { rolesAllow } from '#auth/scope.js';
import { assertRepositoryScope } from '#http/route-guard.js';

// SEC-11 : une permission à portée dépôt sans résolveur de ressource n'est vérifiée que globalement, ou sur
// aucun dépôt précis. Le garde des routes la refuse, sauf si la route se déclare globale (`globalScope`).

const REPO_ID = '01J00000000000000000000000';

/** Permissions qu'un rôle limité à un dépôt peut exercer, d'après la résolution des droits elle-même. */
function grantableOnRepository(permission: Permission): boolean {
  return rolesAllow([{ role: 'maintainer', repoId: REPO_ID }], permission, REPO_ID);
}

// docs/02 §3.5 : ces permissions portent sur le dépôt de la ressource.
const REPO_SCOPED: readonly Permission[] = [
  'repo:read',
  'pkg:upload',
  'pkg:delete',
  'pkg:promote',
  'review:decide',
  'waiver:manage',
  'repo:manage',
  'import:run',
];
const GLOBAL = PERMISSIONS.filter((permission) => !REPO_SCOPED.includes(permission));

const RESOLVERS = [
  ['repoParam', { url: '/x/:repo', method: 'POST' }, { repoParam: 'repo' }],
  ['repoOf', { url: '/x/:id', method: 'POST' }, { repoOf: (): null => null }],
  ['anyRepo', { url: '/x', method: 'GET' }, { anyRepo: true }],
  ['scopeFromBody', { url: '/x', method: 'POST' }, { scopeFromBody: true }],
] as const;

describe('SEC-11 : résolveur de ressource obligatoire', () => {
  it.each(REPO_SCOPED)('refuse %s sans résolveur', (perm) => {
    const route = { url: '/api/v1/packages/:id', method: 'GET', config: { perm } };
    expect(() => assertRepositoryScope(route)).toThrow(/GET \/api\/v1\/packages\/:id.*portée dépôt/);
  });

  it('couvre toute permission qu un rôle limité à un dépôt peut exercer', () => {
    const missing = PERMISSIONS.filter((perm) => grantableOnRepository(perm) && !REPO_SCOPED.includes(perm));
    expect(missing).toEqual([]);
  });

  it.each(RESOLVERS)('accepte le résolveur %s', (_name, route, resolver) => {
    for (const perm of REPO_SCOPED) {
      expect(() => assertRepositoryScope({ ...route, config: { perm, ...resolver } })).not.toThrow();
    }
  });

  it('accepte une route globale déclarée, comme la création de dépôt', () => {
    const route = { url: '/api/v1/repos', method: 'POST', config: { perm: 'repo:manage', globalScope: true } };
    expect(() => assertRepositoryScope(route)).not.toThrow();
  });

  it('ne demande rien à une permission globale ni à une route publique', () => {
    for (const perm of GLOBAL) {
      expect(() => assertRepositoryScope({ url: '/x', method: 'GET', config: { perm } })).not.toThrow();
    }
    expect(() => assertRepositoryScope({ url: '/x', method: 'GET', config: { public: true } })).not.toThrow();
  });
});

describe('SEC-11 : déclaration globalScope', () => {
  it.each(RESOLVERS)('exclut le résolveur %s', (_name, route, resolver) => {
    const config = { perm: 'repo:manage', globalScope: true, ...resolver };
    expect(() => assertRepositoryScope({ ...route, config })).toThrow(/exclusifs/);
  });

  it.each([
    ['non booléen', { perm: 'repo:manage', globalScope: 'oui' }],
    ['faux', { perm: 'repo:manage', globalScope: false }],
    ['sur une permission déjà globale', { perm: 'user:manage', globalScope: true }],
    ['sur une route publique', { public: true, globalScope: true }],
  ])('refuse globalScope %s', (_label, config) => {
    expect(() => assertRepositoryScope({ url: '/x', method: 'POST', config })).toThrow(/globalScope/);
  });
});
