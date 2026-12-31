import { describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { assertRouteDeclared } from '#http/route-guard.js';

function codeOf(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    return error instanceof LockmasterError ? error.code : String(error);
  }
  return undefined;
}

describe('assertRouteDeclared (invariant 7)', () => {
  it.each([
    [{ url: '/healthz', method: 'GET', config: { public: true } }],
    [{ url: '/api/v1/repos', method: 'GET', config: { perm: 'repo:read' } }],
    [{ url: '/api/v1/repos/:repo/packages', method: 'POST', config: { perm: 'pkg:upload', repoParam: 'repo' } }],
    [{ url: '/api/v1/repos/:repo', method: 'DELETE', config: { perm: 'repo:manage', repoParam: 'repo' } }],
    [{ url: '/api/v1/packages/:id', method: 'POST', config: { perm: 'review:decide', repoOf: (): null => null } }],
    [{ url: '/api/v1/review', method: 'GET', config: { perm: 'review:decide', anyRepo: true } }],
    [{ url: '/api/v1/review', method: 'GET', config: { perm: 'review:decide', anyRepo: true, readAlternative: true } }],
    [{ url: '/api/v1/waivers', method: 'POST', config: { perm: 'waiver:manage', scopeFromBody: true } }],
  ])('accepte une route déclarée : %j', (route) => {
    expect(() => assertRouteDeclared(route)).not.toThrow();
  });

  it.each([
    ['sans config', { url: '/x', method: 'GET' }],
    ['config vide', { url: '/x', method: 'GET', config: {} }],
    ['public: false', { url: '/x', method: 'GET', config: { public: false } }],
    ['public non booléen', { url: '/x', method: 'GET', config: { public: 'true' } }],
    ['permission vide', { url: '/x', method: 'GET', config: { perm: '' } }],
    ['permission mal formée', { url: '/x', method: 'GET', config: { perm: 'admin' } }],
    ['public et permission', { url: '/x', method: 'GET', config: { public: true, perm: 'repo:read' } }],
    ["repoParam absent de l'URL", { url: '/x/:id', method: 'GET', config: { perm: 'repo:read', repoParam: 'repo' } }],
    [
      "repoParam préfixe d'un autre paramètre",
      { url: '/repos/:repository/x', method: 'GET', config: { perm: 'repo:read', repoParam: 'repo' } },
    ],
    ['permission inconnue (faute de frappe)', { url: '/x', method: 'GET', config: { perm: 'pkg:uplaod' } }],
    [
      'repoParam sur une route publique',
      { url: '/x/:repo', method: 'GET', config: { public: true, repoParam: 'repo' } },
    ],
    ['repoOf qui n est pas une fonction', { url: '/x', method: 'GET', config: { perm: 'repo:read', repoOf: 'id' } }],
    [
      'repoOf et repoParam ensemble',
      { url: '/x/:repo', method: 'GET', config: { perm: 'repo:read', repoParam: 'repo', repoOf: (): null => null } },
    ],
    [
      'anyRepo et repoOf ensemble',
      { url: '/x', method: 'GET', config: { perm: 'repo:read', anyRepo: true, repoOf: (): null => null } },
    ],
    ['anyRepo non booléen', { url: '/x', method: 'GET', config: { perm: 'repo:read', anyRepo: 'oui' } }],
    [
      'readAlternative sur une écriture',
      { url: '/x', method: 'POST', config: { perm: 'waiver:manage', readAlternative: true } },
    ],
    [
      'readAlternative non booléen',
      { url: '/x', method: 'GET', config: { perm: 'waiver:manage', readAlternative: 1 } },
    ],
    ['anyRepo sur une écriture', { url: '/x', method: 'POST', config: { perm: 'waiver:manage', anyRepo: true } }],
    ['anyRepo sur un DELETE', { url: '/x', method: 'DELETE', config: { perm: 'waiver:manage', anyRepo: true } }],
    ['scopeFromBody sur une lecture', { url: '/x', method: 'GET', config: { perm: 'repo:read', scopeFromBody: true } }],
    ['scopeFromBody non booléen', { url: '/x', method: 'POST', config: { perm: 'repo:read', scopeFromBody: 'oui' } }],
    [
      'scopeFromBody et repoParam ensemble',
      { url: '/x/:repo', method: 'POST', config: { perm: 'repo:read', scopeFromBody: true, repoParam: 'repo' } },
    ],
    [
      'scopeFromBody sur une route publique',
      { url: '/x', method: 'POST', config: { public: true, scopeFromBody: true } },
    ],
    ['repoOf sur une route publique', { url: '/x', method: 'GET', config: { public: true, repoOf: (): null => null } }],
  ])('refuse une route %s', (_label, route) => {
    expect(codeOf(() => assertRouteDeclared(route))).toBe('ROUTE_WITHOUT_PERMISSION');
  });

  it("nomme la route fautive dans l'erreur", () => {
    expect(() => assertRouteDeclared({ url: '/oubliee', method: 'DELETE' })).toThrow(/DELETE \/oubliee/);
  });
});
