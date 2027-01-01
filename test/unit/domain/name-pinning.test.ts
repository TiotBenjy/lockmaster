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

  it.each([
    [['acme', 'acme-17-*'], 'acme-17'],
    [['acme', 'acme-17.1*'], 'acme-17'],
    [['acme', 'acme-web-*'], 'acme-web'],
    [['acme-web', 'acme-web-1.0-beta'], 'acme-web-1'],
  ])(
    "refuse %j : l'exclusion cacherait une version d'un paquet admis, et nomme le motif à ajouter",
    (names, missing) => {
      expect(() => dnfPinning(names)).toThrow(notPinned);
      expect(() => dnfPinning(names)).toThrow(missing);
    },
  );

  it("accepte ces motifs une fois admis le nom qu'il aurait fallu exclure", () => {
    expect(dnfPinning(['acme', 'acme-web', 'acme-web-*']).exclude).toEqual([]);
  });

  // dnf essaie `nom.arch` avant le nom et s'arrête à la première forme trouvée : avec un paquet acme en noarch,
  // `acme.n*` le désigne lui, et acme.net reste caché.
  it.each(['acme.n*', 'acme.*', 'openssl.x*', 'acme.x86_*', 'acme-1-1.n*'])(
    "refuse %s, dont la fin peut être le début d'une architecture",
    (pattern) => {
      expect(() => dnfPinning([pattern])).toThrow(notPinned);
    },
  );

  it.each(['acme.net*', 'acme.net', 'acme.n-*'])('accepte %s, qui ne désigne aucune architecture', (pattern) => {
    expect(dnfPinning([pattern]).include).toEqual([pattern]);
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

  /** Filtres rendus, ou null si les motifs sont refusés. */
  function pinningOrRefusal(allowedNames: readonly string[]) {
    try {
      return dnfPinning(allowedNames);
    } catch (error) {
      expect(error).toEqual(notPinned);
      return null;
    }
  }

  it("aucun nom hors motifs ne reste visible, aucune version d'un nom admis n'est exclue", () => {
    let accepted = 0;
    // Alphabet réduit : les noms, versions et motifs tirés se recouvrent souvent.
    const text = fc.string({ unit: fc.constantFrom('a', 'b', '1', '-', '.'), minLength: 1, maxLength: 6 });
    const version = fc.string({ unit: fc.constantFrom('a', 'b', '1', '.'), minLength: 1, maxLength: 3 });
    const patterns = fc.array(
      fc.tuple(text, fc.constantFrom('', '*')).map((parts) => parts.join('')),
      { minLength: 1, maxLength: 3 },
    );
    fc.assert(
      fc.property(patterns, text, version, version, fc.boolean(), (others, name, ver, rel, versionedPattern) => {
        // Une fois sur deux, le nom est admis et un motif le reprend suivi de sa version.
        const allowedNames = versionedPattern ? [...others, name, `${name}-${ver}-*`] : others;
        const pinning = pinningOrRefusal(allowedNames);
        if (pinning === null) return;
        accepted++;
        const { include, exclude } = pinning;
        const forms = dnfForms(name, ver, rel, 'x86_64');
        const visible = forms.some((form) => nameAllowed(form, include)) && !exclude.includes(name);
        if (visible) expect(nameAllowed(name, allowedNames)).toBe(true);
        if (nameAllowed(name, allowedNames)) expect(forms.filter((form) => exclude.includes(form))).toEqual([]);
      }),
      { numRuns: 20_000 },
    );
    // Les refus ne doivent pas vider la propriété de son sens.
    expect(accepted).toBeGreaterThan(5_000);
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
