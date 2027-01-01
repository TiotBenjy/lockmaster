import { describe, expect, it } from 'vitest';
import { assertRepositoryScope, assertRouteDeclared } from '#http/route-guard.js';

// Déclaration `mfaPending` (SEC-10) : les deux seules routes ouvertes à une session dont le second facteur est
// attendu. Toute autre URL est refusée au démarrage.

const check = (route: { url: string; method: string; config: unknown }) => () => {
  assertRouteDeclared(route);
  assertRepositoryScope(route);
};

describe('mfaPending', () => {
  it.each([
    ['GET', '/login/mfa'],
    ['POST', '/login/mfa'],
    ['POST', '/logout'],
  ])('accepte %s %s', (method, url) => {
    expect(check({ url, method, config: { mfaPending: true } })).not.toThrow();
  });

  it.each([
    ['une autre URL', '/reglages', { mfaPending: true }],
    ['une URL dérivée', '/login/mfa/:id', { mfaPending: true }],
    ["l'API", '/api/v1/logout', { mfaPending: true }],
    ['une valeur non booléenne', '/logout', { mfaPending: 1 }],
    ['faux explicite', '/logout', { mfaPending: false }],
    ['une route publique', '/logout', { mfaPending: true, public: true }],
    ['une permission', '/logout', { mfaPending: true, perm: 'system:read' }],
    ['une portée', '/logout', { mfaPending: true, anyRepo: true }],
    ['une portée globale', '/logout', { mfaPending: true, globalScope: true }],
    ['un corps long', '/logout', { mfaPending: true, longBody: true }],
  ])('refuse %s', (_label, url, config) => {
    expect(check({ url, method: 'POST', config })).toThrow(
      expect.objectContaining({ code: 'ROUTE_WITHOUT_PERMISSION' }),
    );
  });
});
