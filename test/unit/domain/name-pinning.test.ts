import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { aptPinnedNames, dnfPinning } from '#domain/name-pinning.js';
import { nameAllowed } from '#domain/signing-key.js';

// Épinglage par noms (SEC-02). Propriété recherchée pour dnf : aucun nom refusé par nameAllowed n'est visible.

const notPinned = expect.objectContaining({ code: 'CLIENT_SETUP_NOT_PINNED' });

describe('dnfPinning', () => {
  it.each([
    [['acme-*'], ['acme']],
    [['acme-*', 'acme'], []],
    [['acme*'], []],
    [['libacme1'], []],
    [['openssl-3*'], ['openssl']],
    [['acme-web-1.0'], ['acme', 'acme-web', 'acme-web-1']],
    [
      ['acme-a-*', 'acme-b-*'],
      ['acme', 'acme-a', 'acme-b'],
    ],
  ])('%j : exclut les noms raccourcis %j', (allowedNames, exclude) => {
    expect(dnfPinning(allowedNames)).toEqual({ include: allowedNames, exclude });
  });

  it.each([
    '*',
    '**',
    '*.*',
    '*.x86_64',
    '*64',
    '*-99*',
    'acme-*-dev',
    'acme-**',
    'openssl.x86_64',
    'openssl.noarch',
    'acme.x86_64-*',
    'openssl.src',
  ])('refuse %s, que dnf lirait aussi comme une version ou une architecture', (pattern) => {
    expect(() => dnfPinning(['acme-*', pattern])).toThrow(notPinned);
  });

  it('refuse une liste vide', () => {
    expect(() => dnfPinning([])).toThrow(notPinned);
  });

  /**
   * Formes que dnf 4 compare à un motif (Subject.get_best_query, with_nevra) : plus large que lui, qui s'arrête à la
   * première forme trouvée.
   */
  function dnfForms(name: string, version: string, release: string, arch: string): string[] {
    const versioned = `${name}-${version}`;
    const full = `${versioned}-${release}`;
    return [name, `${name}.${arch}`, versioned, full, `${full}.${arch}`, `${name}-0:${version}-${release}.${arch}`];
  }

  it('aucun nom hors motifs ne reste visible', () => {
    // Alphabet réduit : les noms, versions et motifs tirés se recouvrent souvent.
    const text = fc.string({ unit: fc.constantFrom('a', 'b', '1', '-', '.'), minLength: 1, maxLength: 6 });
    const version = fc.string({ unit: fc.constantFrom('a', 'b', '1', '.'), minLength: 1, maxLength: 3 });
    const patterns = fc.array(
      fc.tuple(text, fc.constantFrom('', '*')).map((parts) => parts.join('')),
      { minLength: 1, maxLength: 3 },
    );
    fc.assert(
      fc.property(patterns, text, version, version, (allowedNames, name, ver, rel) => {
        const { include, exclude } = dnfPinning(allowedNames);
        const included = dnfForms(name, ver, rel, 'x86_64').some((form) => nameAllowed(form, include));
        const visible = included && !exclude.includes(name);
        if (visible) expect(nameAllowed(name, allowedNames)).toBe(true);
        if (nameAllowed(name, allowedNames)) expect(exclude).not.toContain(name);
      }),
      { numRuns: 20_000 },
    );
  });
});

describe('aptPinnedNames', () => {
  it('rend les motifs tels quels : apt ne les compare qu au nom', () => {
    expect(aptPinnedNames(['acme-*', '*-acme', 'libacme.x86'])).toEqual(['acme-*', '*-acme', 'libacme.x86']);
  });

  it.each([[[]], [['acme-*', '*']], [['**']]])('refuse %j', (allowedNames) => {
    expect(() => aptPinnedNames(allowedNames)).toThrow(notPinned);
  });
});
