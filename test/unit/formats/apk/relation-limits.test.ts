import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';

// Bornes des relations d'un paquet (docs/03 §4.3) : au-delà, un seul paquet ralentit toutes les commandes apk
// des clients du dépôt, ou les fait planter. Elles s'appliquent dès la lecture du .apk.

const RELATION_KEYS = ['depend', 'provides', 'install_if'];

const codeOf = (key: string, values: readonly string[]) => codeOfLines(values.map((value) => [key, value] as const));

async function codeOfLines(lines: readonly (readonly [string, string])[]): Promise<string> {
  const base = DEFAULT_PKGINFO.filter(([name]) => !RELATION_KEYS.includes(name));
  const bytes = buildApk({ pkginfo: [...base, ...lines] });
  try {
    await apkFormat.parse(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

const relations = (count: number) => Array.from({ length: count }, (_, index) => `so:lib${index}.so.1`);

describe("relations d'un paquet apk", () => {
  it.each([
    ['depend', 512],
    ['provides', 2048],
    ['install_if', 64],
  ])('accepte %s avec %i relations, refuse une de plus', async (key, max) => {
    expect(await codeOf(key, relations(max))).toBe('aucune erreur');
    expect(await codeOf(key, relations(max + 1))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('compte les relations écrites sur une seule ligne, et les conflits', async () => {
    expect(await codeOf('depend', [relations(513).join(' ')])).toBe('FORMAT_LIMIT_EXCEEDED');
    expect(await codeOf('depend', [...relations(512), '!ancien'])).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('borne le produit du nombre de depend par celui de provides', async () => {
    const both = (depends: number, provides: number) =>
      codeOfLines([
        ['depend', relations(depends).join(' ')],
        ['provides', relations(provides).join(' ')],
      ]);
    expect(await both(512, 512)).toBe('aucune erreur');
    expect(await both(128, 2048)).toBe('aucune erreur');
    expect(await both(512, 513)).toBe('FORMAT_LIMIT_EXCEEDED');
    expect(await both(129, 2048)).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it.each(RELATION_KEYS)('borne une relation de %s à 255 octets, version comprise', async (key) => {
    expect(await codeOf(key, [`so:${'m'.repeat(252)}`])).toBe('aucune erreur');
    expect(await codeOf(key, [`so:${'m'.repeat(253)}`])).toBe('FORMAT_LIMIT_EXCEEDED');
    expect(await codeOf(key, [`so:m=1${'.1'.repeat(130)}`])).toBe('FORMAT_LIMIT_EXCEEDED');
    // 128 caractères, mais 256 octets.
    expect(await codeOf(key, ['é'.repeat(128)])).toBe('FORMAT_LIMIT_EXCEEDED');
  });
});
