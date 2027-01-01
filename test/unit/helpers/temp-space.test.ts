import { describe, expect, it } from 'vitest';
import { assertTempSpace } from '#test/helpers/temp-space.js';

const GIB = 1024 ** 3;

describe('espace libre du dossier temporaire avant les tests', () => {
  it('accepte exactement le minimum exigé par serve', () => {
    expect(() => assertTempSpace('/tmp', 10 * GIB)).not.toThrow();
  });

  it('refuse un octet de moins, en nommant le dossier, la cause et le remède', () => {
    const check = () => assertTempSpace('/tmp', 10 * GIB - 1);
    expect(check).toThrow(/\/tmp/);
    expect(check).toThrow(/STORAGE_FULL/);
    expect(check).toThrow(/TMPDIR/);
  });

  it('donne l espace restant en Gio', () => {
    expect(() => assertTempSpace('/tmp', 6.5 * GIB)).toThrow(/6\.5 Gio/);
  });
});
