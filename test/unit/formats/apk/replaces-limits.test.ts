import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { buildApk, DEFAULT_PKGINFO } from '#test/fixtures/builders/apk.js';

// `replaces` n'est pas dans l'index, mais apk le recopie dans /lib/apk/db/installed : trop long, il tronque la
// base des paquets installés du client, avec un code de retour 0 (docs/03 §4.3).

async function codeOf(replaces: readonly string[]): Promise<string> {
  const base = DEFAULT_PKGINFO.filter(([name]) => name !== 'replaces');
  const bytes = buildApk({ pkginfo: [...base, ...replaces.map((value) => ['replaces', value] as const)] });
  try {
    await apkFormat.parse(new BufferSource(bytes), { limits: DEFAULT_LIMITS });
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

/** Quatre relations de 191 octets et trois espaces : 767 octets. */
const FOUR = ['a', 'b', 'c', 'd'].map((letter) => letter.repeat(191));

describe("replaces d'un paquet apk", () => {
  it('est borné à 768 octets au total, espaces compris', async () => {
    const [first = '', ...others] = FOUR;
    expect(await codeOf([[`${first}a`, ...others].join(' ')])).toBe('aucune erreur');
    expect(await codeOf([[`${first}aa`, ...others].join(' ')])).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('compte ensemble les lignes répétées, avec leur séparateur', async () => {
    const [first = '', ...others] = FOUR;
    expect(await codeOf([`${first}a`, ...others])).toBe('aucune erreur');
    expect(await codeOf([`${first}aa`, ...others])).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('borne une relation à 255 octets, version comprise', async () => {
    expect(await codeOf(['m'.repeat(255)])).toBe('aucune erreur');
    expect(await codeOf(['m'.repeat(256)])).toBe('FORMAT_LIMIT_EXCEEDED');
    expect(await codeOf([`m<1${'.1'.repeat(130)}`])).toBe('FORMAT_LIMIT_EXCEEDED');
  });
});
