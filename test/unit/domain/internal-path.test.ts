import { describe, expect, it } from 'vitest';
import { internalPath, parseInternalPath } from '#domain/internal-path.js';

describe('chemin interne', () => {
  it.each(['/', '/review', '/repos/debian-interne?canal=stable&q=a%20b#versions', '/a//b', '/x?next=//autre'])(
    'accepte %j',
    (path) => {
      expect(parseInternalPath(path)).toBe(path);
      expect(internalPath(path)).toBe(path);
    },
  );

  it.each([
    '',
    'review',
    '?cursor=a',
    '#haut',
    '//autre.exemple',
    '///autre.exemple',
    '/\\autre.exemple',
    '\\\\autre.exemple',
    '/a\\b',
    'https://autre.exemple/',
    'javascript:alert(1)',
    ' /review',
    '/a b',
    '/\t/autre.exemple',
    '/\n/autre.exemple',
    '/a\r\nSet-Cookie: b=c',
    '/a\u0000',
    '/a\u007f',
    '/a\u0085',
    '/caf\u00e9',
  ])('refuse %j', (path) => {
    expect(parseInternalPath(path)).toBeNull();
    expect(() => internalPath(path)).toThrow(expect.objectContaining({ code: 'INTERNAL_PATH_INVALID' }));
  });

  it("l'erreur ne recopie pas la valeur reçue", () => {
    expect(() => internalPath('//autre.exemple')).toThrow(expect.not.objectContaining({ message: /autre/ }));
  });

  it("tout chemin accepté reste sur l'origine de la page", () => {
    for (const path of ['/..//autre.exemple', '/.//autre.exemple', '/@autre.exemple', '/a//b']) {
      expect(new URL(parseInternalPath(path) ?? 'https://refuse.test', 'https://lockmaster.test').origin).toBe(
        'https://lockmaster.test',
      );
    }
  });
});
