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
