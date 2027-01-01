import { describe, expect, it } from 'vitest';
import { internalPath, parseInternalPath } from '#domain/internal-path.js';

describe('chemin interne', () => {
  it.each([
    '/',
    '/review',
    '/repos/debian-interne?canal=stable&q=a%20b#versions',
    '/a//b',
    '/x?next=//autre',
    '/a?b=/../c#/./d',
    '/.well-known/a',
    '/a..b/...',
  ])('accepte %j', (path) => {
    expect(parseInternalPath(path)).toBe(path);
    expect(internalPath(path)).toBe(path);
  });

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
    '/..//autre.exemple',
    '/.//autre.exemple',
    '/%2e//autre.exemple',
    '/%2E%2e//autre.exemple',
    '/.%2e/a',
    '/a/../b',
    '/a/./b',
    '/a/..',
    '/a/.?b=c',
    '/a/%2e%2E#d',
  ])('refuse %j', (path) => {
    expect(parseInternalPath(path)).toBeNull();
    expect(() => internalPath(path)).toThrow(expect.objectContaining({ code: 'INTERNAL_PATH_INVALID' }));
  });

  it.each([
    [['/review']],
    [['/review', '//autre.exemple']],
    [undefined],
    [null],
    [{ toString: (): string => '/review' }],
  ])("refuse à l'exécution ce qui n'est pas une chaîne (%j)", (value) => {
    expect(parseInternalPath(value)).toBeNull();
    expect(() => internalPath(value as unknown as string)).toThrow(
      expect.objectContaining({ code: 'INTERNAL_PATH_INVALID' }),
    );
  });

  it("l'erreur ne recopie pas la valeur reçue", () => {
    expect(() => internalPath('//autre.exemple')).toThrow(expect.not.objectContaining({ message: /autre/ }));
  });

  it("un chemin accepté n'est pas réécrit par l'analyse d'URL : son pathname reste interne", () => {
    for (const path of ['/@autre.exemple', '/a//b', '/%2f/a', '/...//a', '/%252e//a']) {
      const url = new URL(parseInternalPath(path) ?? 'https://refuse.test', 'https://lockmaster.test');
      expect([url.origin, url.pathname]).toEqual(['https://lockmaster.test', path]);
    }
  });
});
