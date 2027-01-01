import { describe, expect, it } from 'vitest';
import type { RpmIndex } from '#domain/package-index.types.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { buildRpm, type RpmSpec, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';

// Données d'index d'un RPM (docs/03 §3.3) lues dans l'en-tête pour primary.xml, filelists.xml et other.xml.

async function indexOf(spec: RpmSpec = {}, limits = DEFAULT_LIMITS): Promise<RpmIndex> {
  const parsed = await parseRpm(new BufferSource(buildRpm(spec)), { limits });
  if (parsed.index === undefined) throw new Error("données d'index absentes");
  return parsed.index;
}

async function codeOf(spec: RpmSpec, limits = DEFAULT_LIMITS): Promise<string> {
  try {
    await indexOf(spec, limits);
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

const changelogTags = (times: number[], authors: string[], texts: string[]): RpmTag[] => [
  { tag: 1080, type: TYPE.INT32, value: times },
  { tag: 1081, type: TYPE.STRING_ARRAY, value: authors },
  { tag: 1082, type: TYPE.STRING_ARRAY, value: texts },
];

const WEAK_TAGS: RpmTag[] = [
  { tag: 5046, type: TYPE.STRING_ARRAY, value: ['(a if b)'] },
  { tag: 5047, type: TYPE.STRING_ARRAY, value: [''] },
  { tag: 5048, type: TYPE.INT32, value: [0] },
  { tag: 5049, type: TYPE.STRING_ARRAY, value: ['s'] },
  { tag: 5050, type: TYPE.STRING_ARRAY, value: ['1'] },
  { tag: 5051, type: TYPE.INT32, value: [4] },
  { tag: 5052, type: TYPE.STRING_ARRAY, value: ['p'] },
  { tag: 5053, type: TYPE.STRING_ARRAY, value: [''] },
  { tag: 5054, type: TYPE.INT32, value: [0] },
  { tag: 5055, type: TYPE.STRING_ARRAY, value: ['e'] },
  { tag: 5056, type: TYPE.STRING_ARRAY, value: ['3:1-2'] },
  { tag: 5057, type: TYPE.INT32, value: [2] },
];

describe("parseRpm : données d'index", () => {
  it('sépare epoch, version et release et garde toutes les relations', async () => {
    const { relations } = await indexOf({ tags: WEAK_TAGS });
    expect(relations).toEqual({
      provides: [
        { name: 'hello', operator: 'eq', epoch: 0, version: '2.10', release: '3.el9' },
        { name: 'hello(x86-64)', operator: 'eq', epoch: 0, version: '2.10', release: '3.el9' },
      ],
      requires: [
        { name: 'libc.so.6()(64bit)', operator: 'ge', epoch: 0, version: '2.34' },
        { name: 'rpmlib(PayloadIsXz)', operator: 'le', epoch: 0, version: '5.2', release: '1' },
        { name: '/bin/sh' },
      ],
      conflicts: [{ name: 'hello-old', operator: 'lt', epoch: 0, version: '2.0' }],
      obsoletes: [{ name: 'hello-legacy', operator: 'le', epoch: 1, version: '1.0', release: '1' }],
      recommends: [{ name: '(a if b)' }],
      suggests: [{ name: 's', operator: 'gt', epoch: 0, version: '1' }],
      supplements: [{ name: 'p' }],
      enhances: [{ name: 'e', operator: 'lt', epoch: 3, version: '1', release: '2' }],
    });
  });

  it.each([
    ['posttrans', 1 << 5, true],
    ['prereq', 1 << 6, true],
    ['pretrans', 1 << 7, true],
    ['interpréteur seul', 1 << 8, undefined],
    ['pre', 1 << 9, true],
    ['post', 1 << 10, true],
    ['preun', 1 << 11, undefined],
    ['postun', 1 << 12, undefined],
  ])('marque `pre` comme createrepo_c : %s', async (_label, flag, pre) => {
    const tags: RpmTag[] = [{ tag: 1048, type: TYPE.INT32, value: [12, 10, flag] }];
    const { relations } = await indexOf({ tags });
    expect(relations.requires[2]?.pre).toBe(pre);
    expect(relations.requires[0]).not.toHaveProperty('pre');
  });

  it('ne marque `pre` que les dépendances, pas ce que le paquet fournit', async () => {
    const { relations } = await indexOf({ tags: [{ tag: 1112, type: TYPE.INT32, value: [8 | (1 << 6), 8] }] });
    expect(relations.provides[0]).not.toHaveProperty('pre');
  });

  it('relève dossiers et fantômes par leur position ; un dossier fantôme est un dossier', async () => {
    const files = [
      { name: './etc/a.conf' },
      { name: './var/lib/a', mode: 0o040755 },
      { name: './var/log/a.log' },
      { name: './run/a', mode: 0o040755 },
    ];
    const index = await indexOf({ files, tags: [{ tag: 1037, type: TYPE.INT32, value: [1, 0, 64, 64] }] });
    expect(index.directories).toEqual([1, 3]);
    expect(index.ghosts).toEqual([2]);
  });

  it('lit tailles, date et étendue ; 0 pour une valeur absente', async () => {
    const bytes = buildRpm({ signatureTags: [{ tag: 1007, type: TYPE.INT32, value: 512 }] });
    const parsed = await parseRpm(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    expect(parsed.index).toMatchObject({ buildTime: 1_700_000_000, installedSize: 42, archiveSize: 512 });
    expect(parsed.index?.headerRange).toEqual(parsed.headerRange);
    expect(await indexOf({ omit: [1006, 1009] })).toMatchObject({ buildTime: 0, installedSize: 0, archiveSize: 0 });
  });

  it('prend les tailles sur 64 bits quand elles existent', async () => {
    const index = await indexOf({
      tags: [{ tag: 5009, type: TYPE.INT64, value: 5_000_000_000n }],
      signatureTags: [{ tag: 271, type: TYPE.INT64, value: 6_000_000_000n }],
    });
    expect(index).toMatchObject({ installedSize: 5_000_000_000, archiveSize: 6_000_000_000 });
  });

  it('garde les 10 changelogs les plus récents', async () => {
    const numbers = Array.from({ length: 12 }, (_, index) => index);
    const tags = changelogTags(
      numbers.map((number) => 2000 - number),
      numbers.map((number) => `Zoé <z@example.org> ${number}`),
      numbers.map((number) => `- entrée ${number}`),
    );
    const { changelogs } = await indexOf({ tags });
    expect(changelogs).toHaveLength(10);
    expect(changelogs[0]).toEqual({ author: 'Zoé <z@example.org> 0', time: 2000, text: '- entrée 0' });
    expect(changelogs[9]?.time).toBe(1991);
  });

  it('coupe un changelog trop long et en retire les caractères interdits en XML, sans refuser le paquet', async () => {
    const limits = { ...DEFAULT_LIMITS, maxFieldBytes: 64 };
    const tags = changelogTags([1], ['a\u0001b'], [`${'x'.repeat(63)}é`]);
    const { changelogs } = await indexOf({ tags }, limits);
    expect(changelogs).toEqual([{ author: 'ab', time: 1, text: 'x'.repeat(63) }]);
  });

  it("retire d'un changelog U+007F et les contrôles C1, qu'un terminal interprète", async () => {
    const tags = changelogTags([1], ['Zoé\u007f\u0080'], ['a\u009b2Jb\u0085c\u009f\n\td\u00a0é']);
    const { changelogs } = await indexOf({ tags });
    expect(changelogs).toEqual([{ author: 'Zoé', time: 1, text: 'a2Jbc\n\td\u00a0é' }]);
  });

  const weakExcept = (tag: number): RpmTag[] => WEAK_TAGS.filter((entry) => entry.tag !== tag);
  it.each<[string, RpmSpec]>([
    ['changelogs : noms manquants', { tags: changelogTags([1, 2], ['a'], ['t', 'u']) }],
    ['changelogs : textes manquants', { tags: changelogTags([1, 2], ['a', 'b'], ['t']) }],
    ['changelogs : dates absentes', { tags: changelogTags([1], ['a'], ['t']).slice(1) }],
    ['dates de changelog en INT16', { tags: [{ tag: 1080, type: TYPE.INT16, value: [1] }] }],
    ['textes de changelog en I18NSTRING', { tags: [{ tag: 1082, type: TYPE.I18N, value: ['t'] }] }],
    ['drapeaux de fichiers en INT16', { tags: [{ tag: 1037, type: TYPE.INT16, value: [0] }] }],
    ['drapeaux de fichiers en trop', { tags: [{ tag: 1037, type: TYPE.INT32, value: [0, 0] }] }],
    ['modes de fichiers absents', { omit: [1030] }],
    ['modes de fichiers en trop', { tags: [{ tag: 1030, type: TYPE.INT16, value: [0, 0] }] }],
    ['relation faible sans drapeaux', { tags: weakExcept(5048) }],
    ['relation faible sans version', { tags: weakExcept(5053) }],
    [
      'drapeaux de relation faible en STRING',
      { tags: [...weakExcept(5051), { tag: 5051, type: TYPE.STRING, value: '4' }] },
    ],
    [
      'nom de relation faible en I18NSTRING',
      { tags: [...weakExcept(5046), { tag: 5046, type: TYPE.I18N, value: ['a'] }] },
    ],
    ['sens de relation faible invalide', { tags: [...weakExcept(5051), { tag: 5051, type: TYPE.INT32, value: [6] }] }],
    ['taille de payload en STRING', { signatureTags: [{ tag: 1007, type: TYPE.STRING, value: '1' }] }],
  ])('refuse : %s (FORMAT_INVALID)', async (_label, spec) => {
    expect(await codeOf(spec)).toBe('FORMAT_INVALID');
  });

  it('refuse plus de relations que rpmMaxRelations (FORMAT_LIMIT_EXCEEDED)', async () => {
    expect(await codeOf({}, { ...DEFAULT_LIMITS, rpmMaxRelations: 2 })).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('reste identique après JSON et après passage entre threads', async () => {
    const index = await indexOf({ tags: [...WEAK_TAGS, ...changelogTags([1], ['a'], ['t'])] });
    expect(JSON.parse(JSON.stringify(index))).toEqual(index);
    expect(structuredClone(index)).toEqual(index);
  });
});
