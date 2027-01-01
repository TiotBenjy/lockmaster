import { describe, expect, it } from 'vitest';
import { readApkMetadata } from '#formats/apk/metadata.js';
import { parsePkgInfo } from '#formats/apk/pkginfo.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { DEFAULT_PKGINFO, pkginfoText } from '#test/fixtures/builders/apk.js';

// Un .PKGINFO peut répéter une clé des dizaines de milliers de fois avant que les bornes de relations ne le
// refusent : sa lecture doit rester linéaire.

describe('clés répétées de .PKGINFO', () => {
  it('sont lues en un temps proportionnel à leur nombre', () => {
    const count = 60_000;
    const base = DEFAULT_PKGINFO.filter(([name]) => name !== 'depend');
    const repeated = Array.from({ length: count }, (_, index) => ['depend', `a${index}`] as const);
    const text = pkginfoText([...base, ...repeated], 'a'.repeat(64));
    const info = parsePkgInfo(Buffer.from(text), { ...DEFAULT_LIMITS, maxControlTextBytes: 1 << 24 });

    const start = performance.now();
    const { control } = readApkMetadata(info);
    const elapsed = performance.now() - start;

    expect(control['depend']?.split(' ')).toEqual(repeated.map(([, value]) => value));
    // Quelques dizaines de millisecondes ; plus de dix secondes quand chaque valeur recopiait les précédentes.
    expect(elapsed).toBeLessThan(5000);
  }, 60_000);
});
