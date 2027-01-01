import { describe, expect, it } from 'vitest';
import { groupNameKey, normalizeGroupName } from '#auth/identity/group-name.js';

// Noms de groupe : une seule écriture par nom, et pas de mélange d'alphabets qui imiterait un autre groupe.

describe('normalizeGroupName', () => {
  it.each([
    ['espaces autour', '  Équipe CI ', 'Équipe CI'],
    ['espace insécable et espaces répétés', 'Équipe\u00a0  CI', 'Équipe CI'],
    ['lettres pleine chasse', '\uff21\uff24\uff2d', 'ADM'],
    ['ligature', 'o\ufb03ce', 'office'],
    ['accent décomposé', 'E\u0301quipe', 'Équipe'],
    [
      'nom entièrement cyrillique',
      '\u041a\u043e\u043c\u0430\u043d\u0434\u0430 2',
      '\u041a\u043e\u043c\u0430\u043d\u0434\u0430 2',
    ],
    ['nom entièrement grec', '\u039f\u03bc\u03ac\u03b4\u03b1', '\u039f\u03bc\u03ac\u03b4\u03b1'],
    ['nom japonais (kanji et kana)', '\u958b\u767a\u30c1\u30fc\u30e0', '\u958b\u767a\u30c1\u30fc\u30e0'],
  ])('%s', (_label, text, expected) => {
    expect(normalizeGroupName(text)).toBe(expected);
  });

  it.each([
    ['vide une fois rogné', '   '],
    ['a cyrillique dans un nom latin', '\u0430dmins-secours'],
    ['omicron grec dans un nom latin', '\u03bfps'],
    ['cyrillique et grec mêlés', '\u0430\u03b2'],
    ['caractère invisible', 'a\u200bb'],
    ['remplissage hangul, invisible', '\u3164'],
    ['remplissage hangul demi-chasse', '\uffa0'],
    ['remplissage jungseong après une syllabe', '\uac00\u1160'],
    ['diacritique ignorable', 'a\u034f'],
    ['ponctuation', 'a/b'],
    ['initiale non alphanumérique', '-ops'],
    ['plus de 64 caractères', 'x'.repeat(65)],
    ['plus de 64 caractères après normalisation', '\ufb03'.repeat(22)],
  ])('refuse : %s', (_label, text) => {
    expect(normalizeGroupName(text)).toBeNull();
  });
});

describe('groupNameKey', () => {
  it('ignore la casse, accents compris, et les séparateurs', () => {
    const expected = groupNameKey('admins-secours');
    for (const name of ['Admins-Secours', 'ADMINS SECOURS', 'admins_secours', 'admins.secours', 'adminssecours']) {
      expect(groupNameKey(name)).toBe(expected);
    }
    expect(groupNameKey('ÉQUIPE')).toBe(groupNameKey('équipe'));
    expect(groupNameKey('admins-secours-2')).not.toBe(expected);
  });
});
