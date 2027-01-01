// Bornes des champs d'un RPM (docs/03 §3.3) : un seul paquet aux champs démesurés rendrait primary.xml
// illisible pour dnf (« Huge input lookup » de libxml2), donc tout le dépôt indisponible. Chaque borne est
// vérifiée à sa valeur exacte, acceptée, et juste au-dessus, refusée.

import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { parseRpm } from '#formats/rpm/format.js';
import { buildRpm, type RpmSpec, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';

const LIMIT = 'FORMAT_LIMIT_EXCEEDED';

const parse = (spec: RpmSpec, limits = DEFAULT_LIMITS) => parseRpm(new BufferSource(buildRpm(spec)), { limits });

async function codeOf(spec: RpmSpec, limits = DEFAULT_LIMITS): Promise<string> {
  try {
    await parse(spec, limits);
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

describe('identité', () => {
  /** `-2.10-3.el9.x86_64.rpm` : ce qui suit le nom dans le nom du fichier publié. */
  const SUFFIX = '-2.10-3.el9.x86_64.rpm'.length;

  it('admet un nom de fichier publié de 255 octets, et pas un de plus', async () => {
    expect(await codeOf({ name: 'n'.repeat(255 - SUFFIX) })).toBe('aucune erreur');
    expect(await codeOf({ name: 'n'.repeat(256 - SUFFIX) })).toBe(LIMIT);
  });

  it.each<[string, RpmSpec]>([
    ['version', { version: '1'.repeat(11_000_000) }],
    ['release', { release: '1'.repeat(300) }],
    ['architecture', { arch: 'a'.repeat(300) }],
  ])('refuse une %s démesurée', async (_label, spec) => {
    expect(await codeOf(spec)).toBe(LIMIT);
  });

  it('borne SOURCERPM à 255 octets', async () => {
    const source = (length: number): RpmTag[] => [
      { tag: 1044, type: TYPE.STRING, value: `${'s'.repeat(length - '-1-1.src.rpm'.length)}-1-1.src.rpm` },
    ];
    expect(await codeOf({ tags: source(255) })).toBe('aucune erreur');
    expect(await codeOf({ tags: source(256) })).toBe(LIMIT);
  });
});

describe('version de relation', () => {
  const conflict = (version: string): RpmTag[] => [{ tag: 1055, type: TYPE.STRING_ARRAY, value: [version] }];

  it('admet 1024 octets, et pas un de plus', async () => {
    expect(await codeOf({ tags: conflict('1'.repeat(1024)) })).toBe('aucune erreur');
    expect(await codeOf({ tags: conflict('1'.repeat(1025)) })).toBe(LIMIT);
    expect(await codeOf({ tags: conflict('1'.repeat(11_000_000)) })).toBe(LIMIT);
  });

  it('borne aussi les relations faibles, lues pour le seul index', async () => {
    const tags: RpmTag[] = [
      { tag: 5055, type: TYPE.STRING_ARRAY, value: ['e'] },
      { tag: 5056, type: TYPE.STRING_ARRAY, value: ['1'.repeat(1025)] },
      { tag: 5057, type: TYPE.INT32, value: [8] },
    ];
    expect(await codeOf({ tags })).toBe(LIMIT);
  });
});

describe('chemins installés', () => {
  const MODE = 0o100644;
  /** `count` fichiers dans un même dossier de `directoryBytes` octets, `/` final compris. */
  const shared = (directoryBytes: number, count: number, name = 'x'): RpmSpec => ({
    tags: [
      { tag: 1116, type: TYPE.INT32, value: Array.from({ length: count }, () => 0) },
      { tag: 1117, type: TYPE.STRING_ARRAY, value: Array.from({ length: count }, () => name) },
      { tag: 1118, type: TYPE.STRING_ARRAY, value: [`/${'d'.repeat(directoryBytes - 2)}/`] },
      { tag: 1030, type: TYPE.INT16, value: Array.from({ length: count }, () => MODE) },
    ],
  });

  it('admet un chemin de 4096 octets, et pas un de plus', async () => {
    expect(await codeOf(shared(4095, 1))).toBe('aucune erreur');
    expect(await codeOf(shared(4096, 1))).toBe(LIMIT);
    // En octets, pas en caractères.
    expect(await codeOf(shared(4095, 1, 'é'))).toBe(LIMIT);
  });

  it('borne le total des octets de chemins, dossier partagé compté pour chaque fichier', async () => {
    const limits = { ...DEFAULT_LIMITS, rpmMaxPathsXmlBytes: 1000 };
    expect(await codeOf(shared(99, 10), limits)).toBe('aucune erreur');
    expect(await codeOf(shared(99, 11), limits)).toBe(LIMIT);
  });

  it('compte les octets écrits dans le XML, après échappement', async () => {
    // `/&<>/` s'écrit sur 15 octets, `é` sur 2.
    const tags = (name: string): RpmTag[] => [
      { tag: 1117, type: TYPE.STRING_ARRAY, value: [name] },
      { tag: 1118, type: TYPE.STRING_ARRAY, value: ['/&<>/'] },
    ];
    const limits = { ...DEFAULT_LIMITS, rpmMaxPathsXmlBytes: 17 };
    expect(await codeOf({ tags: tags('é') }, limits)).toBe('aucune erreur');
    expect(await codeOf({ tags: tags('éa') }, limits)).toBe(LIMIT);
  });

  it('refuse 16 000 chemins de 4 Kio en `&`, petit paquet au très gros index', async () => {
    const directory = { tag: 1118, type: TYPE.STRING_ARRAY, value: [`/${'&'.repeat(4093)}/`] };
    const others = (shared(4095, 16_000).tags ?? []).filter((tag) => tag.tag !== 1118);
    expect(await codeOf({ tags: [...others, directory] })).toBe(LIMIT);
  });

  it('refuse un long dossier partagé par 100 000 fichiers', async () => {
    expect(await codeOf(shared(4000, 100_000))).toBe(LIMIT);
  });
});

describe('textes et nombre de relations', () => {
  it.each([
    ['SUMMARY', 1004, TYPE.I18N],
    ['DESCRIPTION', 1005, TYPE.I18N],
    ['BUILDHOST', 1007, TYPE.STRING],
    ['VENDOR', 1011, TYPE.STRING],
    ['LICENSE', 1014, TYPE.STRING],
    ['PACKAGER', 1015, TYPE.STRING],
    ['GROUP', 1016, TYPE.I18N],
    ['URL', 1020, TYPE.STRING],
  ])('borne %s à maxFieldBytes', async (_label, tag, type) => {
    const field = (bytes: number): RpmTag[] => {
      const text = 'a'.repeat(bytes);
      return [{ tag, type, value: type === TYPE.I18N ? [text] : text }];
    };
    expect(await codeOf({ tags: field(65_536) })).toBe('aucune erreur');
    expect(await codeOf({ tags: field(65_537) })).toBe(LIMIT);
  });

  it('borne les octets de relations écrits dans le XML, noms et versions, toutes listes ensemble', async () => {
    // Une relation forte et une faible : `&"` s'écrit sur 11 octets, `'<>` sur 14, `1.0` sur 3.
    const spec: RpmSpec = {
      omit: [1047, 1112, 1113, 1049, 1048, 1050, 1090, 1114, 1115],
      tags: [
        { tag: 1054, type: TYPE.STRING_ARRAY, value: ['&"'] },
        { tag: 1055, type: TYPE.STRING_ARRAY, value: ['1.0'] },
        { tag: 5049, type: TYPE.STRING_ARRAY, value: ["'<>"] },
        { tag: 5050, type: TYPE.STRING_ARRAY, value: ['1.0'] },
        { tag: 5051, type: TYPE.INT32, value: [8] },
      ],
    };
    const exact = 11 + 3 + 14 + 3;
    expect(await codeOf(spec, { ...DEFAULT_LIMITS, rpmMaxRelationsXmlBytes: exact })).toBe('aucune erreur');
    expect(await codeOf(spec, { ...DEFAULT_LIMITS, rpmMaxRelationsXmlBytes: exact - 1 })).toBe(LIMIT);
  });

  it('borne le total des relations du paquet, relations faibles comprises', async () => {
    // Paquet par défaut : 2 provides, 3 requires, 1 conflicts, 1 obsoletes ; plus 2 suggests.
    const tags: RpmTag[] = [
      { tag: 5049, type: TYPE.STRING_ARRAY, value: ['a', 'b'] },
      { tag: 5050, type: TYPE.STRING_ARRAY, value: ['', ''] },
      { tag: 5051, type: TYPE.INT32, value: [0, 0] },
    ];
    expect(await codeOf({ tags }, { ...DEFAULT_LIMITS, rpmMaxRelations: 9 })).toBe('aucune erreur');
    expect(await codeOf({ tags }, { ...DEFAULT_LIMITS, rpmMaxRelations: 8 })).toBe(LIMIT);
  });
});

// Un décodeur UTF-8 retire par défaut la marque U+FEFF en tête : le client, lui, la garde. Un nom qui
// diffère de ce que lit rpm contournerait les règles sur les noms (SEC-02).
describe('marque U+FEFF en tête de valeur', () => {
  it.each<[string, RpmSpec]>([
    ['NAME', { name: '\ufeffopenssl' }],
    ['VERSION', { version: '\ufeff1' }],
    ['RELEASE', { release: '\ufeff1' }],
    ['ARCH', { arch: '\ufeffnoarch' }],
    ['dossier', { tags: [{ tag: 1118, type: TYPE.STRING_ARRAY, value: ['\ufeff/usr/bin/'] }] }],
    ['première locale', { tags: [{ tag: 100, type: TYPE.STRING_ARRAY, value: ['\ufeffC', 'fr'] }] }],
  ])('est refusée dans : %s', async (_label, spec) => {
    expect(await codeOf(spec)).toBe('FORMAT_INVALID');
  });

  it('est gardée telle quelle dans un nom de relation et un texte', async () => {
    const parsed = await parse({
      tags: [
        { tag: 1054, type: TYPE.STRING_ARRAY, value: ['\ufeffopenssl'] },
        { tag: 1004, type: TYPE.I18N, value: ['\ufeffrésumé'] },
      ],
    });
    expect(parsed.conflicts?.[0]?.name).toBe('\ufeffopenssl');
    expect(parsed.control['Summary']).toBe('\ufeffrésumé');
  });
});
