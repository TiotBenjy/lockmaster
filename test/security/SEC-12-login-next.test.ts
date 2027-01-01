import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { nextPath } from '#http/auth/next-path.js';

// Redirection après connexion (paramètre `next`, fourni par le client) : toujours une page de l'application,
// jamais une autre origine ni les pages de connexion. Une valeur refusée mène à l'accueil, sans erreur.

const ORIGIN = 'https://lockmaster.example.com';

describe('nextPath', () => {
  it.each(['/', '/reviews', '/repos/debian?page=2#fin', '/loginx', '/search?q=/login'])('garde %s', (value) => {
    expect(nextPath(value)).toBe(value);
  });

  it.each([
    ['absent', undefined],
    ['vide', ''],
    ['répété', ['/a', '/b']],
    ['objet', { path: '/a' }],
    ['autre origine', 'https://evil.example/'],
    ['origine implicite', '//evil.example'],
    ['barre inverse', '/\\evil.example'],
    ['tabulation', '/\t/evil.example'],
    ['saut de ligne', '/a\r\nset-cookie: x=1'],
    ['segments remontants', '/..//evil.example'],
    ['script', 'javascript:alert(1)'],
    ['trop long', `/${'a'.repeat(2048)}`],
    ['connexion', '/login'],
    ['connexion avec requête', '/login?next=/login'],
    ['connexion avec fragment', '/login#x'],
    ['second facteur', '/login/mfa'],
    ['déconnexion', '/logout'],
    ['déconnexion, barre finale', '/logout/'],
  ])('%s : accueil', (_label, value) => {
    expect(nextPath(value)).toBe('/');
  });

  it("ne sort jamais de l'origine", () => {
    const piece = fc.constantFrom('/', '\\', '.', '..', '%2e', '\t', '\n', ':', '@', '?', '#', 'evil.example', 'a');
    const candidate = fc.oneof(
      fc.string(),
      fc.array(piece).map((pieces) => `/${pieces.join('')}`),
    );
    fc.assert(
      fc.property(candidate, (value) => {
        expect(new URL(nextPath(value), ORIGIN).origin).toBe(ORIGIN);
      }),
    );
  });
});
