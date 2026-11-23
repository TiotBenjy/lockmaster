import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { nameAllowed } from '../../../src/domain/signing-key.js';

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

  it('reste linéaire sur un motif pathologique', () => {
    const started = performance.now();
    expect(nameAllowed(`${'a'.repeat(5000)}b`, [`${'*a'.repeat(60)}*c`])).toBe(false);
    expect(performance.now() - started).toBeLessThan(500);
  });
});
