import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { compileNamePatterns } from '#domain/name-patterns.js';
import { nameAllowed } from '#domain/signing-key.js';

/** Définition de référence, sur de petits mots : expression régulière ancrée, `*` seul spécial. */
const reference = (name: string, pattern: string): boolean =>
  new RegExp(`^${pattern.replace(/[.+]/g, '\\$&').replaceAll('*', '.*')}$`).test(name);

// Motifs de noms liés à une clé de dépôt (ADR-0009, docs/05 repository.allowed_names) : glob dont seul
// `*` est spécial (zéro caractère ou plus), ancré aux deux bouts, sensible à la casse.

describe('nameAllowed', () => {
  it.each([
    ['hello', ['hello']],
    ['hello', ['*']],
    ['lockmaster-agent', ['lockmaster-*']],
    ['lockmaster-', ['lockmaster-*']],
    ['py3-foo', ['*-foo']],
    ['a.b+c_d', ['a.b+c_d']],
    ['libx-dev', ['nope', 'lib*-dev']],
  ])('accepte %s avec %j', (name, patterns) => {
    expect(nameAllowed(name, patterns)).toBe(true);
  });

  it.each([
    ['openssl', []],
    ['openssl', ['lockmaster-*']],
    ['xhello', ['hello']],
    ['hellox', ['hello']],
    ['Hello', ['hello']],
    ['aXb', ['a.b']],
    ['aab', ['a+b']],
    ['', ['*x']],
  ])('refuse %s avec %j', (name, patterns) => {
    expect(nameAllowed(name, patterns)).toBe(false);
  });

  it('un motif sans * ne reconnaît que le nom identique (propriété)', () => {
    const word = fc.stringMatching(/^[A-Za-z0-9+._-]{1,20}$/);
    fc.assert(fc.property(word, word, (name, pattern) => nameAllowed(name, [pattern]) === (name === pattern)));
  });

  it('donne le même résultat que la définition par expression régulière (propriété)', () => {
    const name = fc.stringMatching(/^[ab.]{0,12}$/);
    const pattern = fc.stringMatching(/^[ab.*]{1,8}$/);
    fc.assert(
      fc.property(name, pattern, (word, glob) => {
        expect(nameAllowed(word, [glob])).toBe(reference(word, glob));
      }),
      { numRuns: 5000 },
    );
  });

  it('256 motifs hostiles et 2 000 noms distincts : bien moins d une seconde', () => {
    const allowed = compileNamePatterns(Array.from({ length: 256 }, (_, n) => `*${'a'.repeat(63)}${n}b`));
    const started = performance.now();
    for (let index = 0; index < 2000; index += 1) expect(allowed(`${'a'.repeat(120)}${index}`)).toBe(false);
    expect(performance.now() - started).toBeLessThan(1000);
  });

  it('reste linéaire sur un motif pathologique', () => {
    const started = performance.now();
    expect(nameAllowed(`${'a'.repeat(5000)}b`, [`${'*a'.repeat(60)}*c`])).toBe(false);
    expect(performance.now() - started).toBeLessThan(500);
  });
});
