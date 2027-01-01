import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { parseApkDependencies } from '#formats/apk/pkginfo.js';
import { claimedNames } from '#formats/apk/signing-input.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';

// Le seul séparateur de relations est l'espace U+0020, une seule à la fois, comme dans tous les index officiels
// d'Alpine 3.20 et 3.22 : tout autre blanc serait découpé autrement par apk que par le signataire.

const invalid = expect.objectContaining({ code: 'FORMAT_INVALID' });

describe('séparateur de relations apk', () => {
  it.each([
    ['espace insécable', 'a\u00a0b'],
    ['espace cadratin', 'a\u2003b'],
    ['séparateur de ligne', 'a\u2028b'],
    ['marque U+FEFF', 'a\ufeffb'],
    ['deux espaces', 'a  b'],
    ['espace en tête', ' a'],
    ['espace en fin', 'a '],
    ['relation vide', ''],
  ])('refuse : %s', async (_label, value) => {
    expect(() => parseApkDependencies([value])).toThrow(invalid);
    for (const key of ['depend', 'provides', 'replaces', 'install_if']) {
      const bytes = buildApk({ pkginfo: [...DEFAULT_PKGINFO, [key, value]] });
      await expect(apkFormat.parse(new BufferSource(bytes), { limits: DEFAULT_LIMITS })).rejects.toMatchObject({
        code: 'FORMAT_INVALID',
      });
    }
  });

  it('le signataire refuse aussi ces séparateurs, et accepte un champ absent', () => {
    expect(() => claimedNames('acme=1\u00a0openssl=9', '')).toThrow(invalid);
    expect(() => claimedNames('', 'acme  openssl')).toThrow(invalid);
    expect(claimedNames('', '')).toEqual([]);
    expect(claimedNames('acme=1 openssl=9', 'busybox')).toEqual(['acme', 'openssl', 'busybox']);
  });
});
