// Textes traduits d'un en-tête RPM (docs/03 §3.1) : plusieurs locales sont admises pour le résumé, la
// description et le groupe seulement, et seul le premier texte, celui de la locale C, est lu. Tout champ
// dont dépend une décision garde une valeur unique, la même pour tous les clients.

import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { type HeaderKind, parseRpmHeader } from '#formats/rpm/header.js';
import { buildHeader, buildRpm, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';

const locales = (...value: string[]): RpmTag => ({ tag: 100, type: TYPE.STRING_ARRAY, value });
const translated = (tag: number, ...value: string[]): RpmTag => ({ tag, type: TYPE.I18N, value });

const parse = (tags: readonly RpmTag[], omit: readonly number[] = []) =>
  rpmFormat.parse(new BufferSource(buildRpm({ tags, omit })), { limits: DEFAULT_LIMITS });

const readHeader = (tags: RpmTag[], kind: HeaderKind = 'main') =>
  parseRpmHeader(buildHeader(tags, kind === 'main' ? 63 : 62), kind, DEFAULT_LIMITS);

describe("textes traduits d'un en-tête rpm", () => {
  it('lit le premier texte du résumé, de la description et du groupe', async () => {
    const { control } = await parse([
      locales('C', 'fr', 'de'),
      translated(1004, 'tool', 'outil', 'Werkzeug'),
      translated(1005, 'A tool.\nLine 2', 'Un outil.'),
      translated(1016, 'System', 'Système', 'System'),
    ]);
    expect(control).toMatchObject({ Summary: 'tool', Description: 'A tool.\nLine 2', Group: 'System' });
  });

  it('admet moins de textes que de locales (relevé dans Rocky 9)', async () => {
    const { control } = await parse([locales('C', 'fr', 'fr_FR'), translated(1004, 'tool', 'outil')]);
    expect(control['Summary']).toBe('tool');
  });

  it("ne dépend pas de la place de la table dans l'en-tête", () => {
    const header = readHeader([translated(1004, 'tool', 'outil'), locales('C', 'fr')]);
    expect(header.string(1004)).toBe('tool');
    expect(() => readHeader([translated(1004, 'tool', 'outil'), locales('fr', 'C')])).toThrowError(
      /table de traductions/,
    );
  });

  it.each<[string, RpmTag[], RegExp]>([
    ['première locale différente de C', [locales('fr', 'C'), translated(1004, 'un')], /table de traductions/],
    ['première locale C.UTF-8', [locales('C.UTF-8', 'fr'), translated(1004, 'un')], /table de traductions/],
    ['première locale vide', [locales('', 'C'), translated(1004, 'un')], /table de traductions/],
    ['plus de textes que de locales', [locales('C', 'fr'), translated(1004, 'a', 'b', 'c')], /plusieurs langues/],
    ['tag inconnu traduit', [locales('C', 'fr'), translated(4242, 'a', 'b')], /plusieurs langues/],
    ['NAME traduit', [locales('C', 'fr'), translated(1000, 'hello', 'openssl')], /tag 1000 de type 9/],
    ['NAME en I18NSTRING à un élément', [locales('C', 'fr'), translated(1000, 'hello')], /tag 1000 de type 9/],
    ['LICENSE traduite', [locales('C', 'fr'), translated(1014, 'MIT', 'GPL')], /tag 1014 de type 9/],
    ['POSTIN traduit', [locales('C', 'fr'), translated(1024, 'true', 'false')], /tag 1024 de type 9/],
    [
      'table au mauvais type',
      [{ tag: 100, type: TYPE.I18N, value: ['C', 'fr'] }, translated(1004, 'un')],
      /table de traductions/,
    ],
  ])('refuse : %s (FORMAT_INVALID)', async (_label, tags, message) => {
    await expect(parse(tags)).rejects.toMatchObject({
      code: 'FORMAT_INVALID',
      message: expect.stringMatching(message),
    });
  });

  // `rpm -qi` affiche la traduction de la locale du client : elle obéit aux mêmes règles que le premier texte.
  it.each<[string, RpmTag]>([
    ['ESC dans le résumé', translated(1004, 'tool', 'outil \u001b[2J')],
    ['saut de ligne dans le résumé', translated(1004, 'tool', 'outil\nfaux champ')],
    ['ESC dans la description', translated(1005, 'A tool.', 'Un outil.\u001b[2J')],
    ['C1 dans le groupe', translated(1016, 'System', 'Système\u009b2J')],
    ['dernier texte seulement', translated(1004, 'tool', 'outil', 'Werk\u0007zeug')],
  ])('refuse un caractère interdit dans une traduction : %s', async (_label, tag) => {
    await expect(parse([locales('C', 'fr', 'de'), tag])).rejects.toMatchObject({ code: 'FORMAT_INVALID' });
  });

  it('borne chaque traduction comme le premier texte', async () => {
    const withText = (length: number) => parse([locales('C', 'fr'), translated(1005, 'A tool.', 'a'.repeat(length))]);
    await expect(withText(65_536)).resolves.toBeDefined();
    await expect(withText(65_537)).rejects.toMatchObject({ code: 'FORMAT_LIMIT_EXCEEDED' });
  });

  it('admet saut de ligne et tabulation dans une description traduite', async () => {
    await expect(parse([locales('C', 'fr'), translated(1005, 'A tool.', 'Un\n\toutil.')])).resolves.toBeDefined();
  });

  it('admet les formes de locales relevées dans les dépôts officiels', async () => {
    const tags = [locales('C', 'zh_CN', 'fr.UTF8', 'pl.UTF-8', 'sr@latin'), translated(1004, 'tool')];
    await expect(parse(tags)).resolves.toBeDefined();
  });

  it.each([
    ['en double', ['C', 'fr', 'fr']],
    ['C en double', ['C', 'C']],
    ['vide', ['C', '']],
    ['avec ESC', ['C', 'fr\u001b[2J']],
    ['avec espace', ['C', 'fr FR']],
    ['avec barre oblique', ['C', '../fr']],
  ])('refuse une locale %s', async (_label, value) => {
    await expect(parse([locales(...value), translated(1004, 'tool')])).rejects.toMatchObject({
      code: 'FORMAT_INVALID',
      message: expect.stringMatching(/table de traductions/),
    });
  });

  it('refuse plusieurs textes sans table de traductions', async () => {
    await expect(parse([translated(1004, 'un', 'deux')], [100])).rejects.toThrowError(/plusieurs langues/);
  });

  it("garde une seule locale dans l'en-tête de signature", () => {
    expect(() => readHeader([locales('C', 'fr')], 'signature')).toThrowError(/table de traductions/);
    expect(() => readHeader([locales('C'), translated(1004, 'a', 'b')], 'signature')).toThrowError(/plusieurs langues/);
  });
});
