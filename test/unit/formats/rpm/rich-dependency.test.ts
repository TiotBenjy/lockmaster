import { describe, expect, it } from 'vitest';
import { richDependencyNames } from '#formats/rpm/rich-dependency.js';

// Dépendances riches (lib/rpmds.c, rpmrichParse) : noms cités, sans opérateurs ni versions.

describe('noms d une dépendance riche', () => {
  const cases: readonly (readonly [string, readonly string[]])[] = [
    ['(openssl)', ['openssl']],
    ['(openssl and bash)', ['openssl', 'bash']],
    ['(openssl >= 1:3.0-1 if (bash or zsh) else dash)', ['openssl', 'bash', 'zsh', 'dash']],
    ['(openssl with openssl < 4)', ['openssl', 'openssl']],
    ['(a without b unless c)', ['a', 'b', 'c']],
    ['(libfoo.so.1()(64bit) and perl(Foo::Bar))', ['libfoo.so.1()(64bit)', 'perl(Foo::Bar)']],
    ['((openssl)and(bash))', ['openssl', 'bash']],
    ['(and and or)', ['and', 'or']],
  ];
  for (const [text, names] of cases) {
    it(`lit ${text}`, () => expect([...richDependencyNames(text)]).toEqual(names));
  }

  it('rend tout mot inattendu comme un nom, plutôt que de le taire', () => {
    expect([...richDependencyNames('(acme openssl')]).toEqual(['acme', 'openssl']);
  });

  it('reste linéaire sur une entrée hostile de 64 Kio', () => {
    const started = performance.now();
    expect([...richDependencyNames('('.repeat(65_536))]).toHaveLength(0);
    expect([...richDependencyNames(`a${'('.repeat(65_535)}`)]).toHaveLength(1);
    expect(performance.now() - started).toBeLessThan(1000);
  });
});
