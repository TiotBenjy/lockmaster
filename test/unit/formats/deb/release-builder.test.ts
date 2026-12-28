import { describe, expect, it } from 'vitest';
import { parseRelease } from '#formats/deb/release.js';
import { buildRelease, type ReleaseInput } from '#formats/deb/release-builder.js';

// Release d'un canal APT (docs/03 §2.4) : forme canonique acceptée par le contrôle apt-release du
// signataire (ADR-0009) et relue par le lecteur strict ; sommes de contrôle triées ; aucune date implicite.

const DATE = new Date('2026-12-26T10:00:00Z');
const input = (patch: Partial<ReleaseInput> = {}): ReleaseInput => ({
  origin: 'lockmaster-debian-bookworm',
  label: 'lockmaster-debian-bookworm stable',
  suite: 'stable',
  codename: 'bookworm',
  date: DATE,
  validUntil: new Date(DATE.getTime() + 7 * 86_400_000),
  architectures: ['arm64', 'amd64'],
  components: ['main'],
  description: 'Lockmaster debian-bookworm stable',
  files: [
    { path: 'main/binary-amd64/Packages.gz', size: 20, sha256: 'b'.repeat(64), sha512: 'd'.repeat(128) },
    { path: 'main/binary-amd64/Packages', size: 100, sha256: 'a'.repeat(64), sha512: 'c'.repeat(128) },
  ],
  ...patch,
});

describe('buildRelease', () => {
  it("écrit les champs dans l'ordre, Acquire-By-Hash et les sommes SHA256 puis SHA512 triées", () => {
    const text = buildRelease(input());
    expect(text).toBe(
      [
        'Origin: lockmaster-debian-bookworm',
        'Label: lockmaster-debian-bookworm stable',
        'Suite: stable',
        'Codename: bookworm',
        'Date: Sat, 26 Dec 2026 10:00:00 UTC',
        'Valid-Until: Sat, 02 Jan 2027 10:00:00 UTC',
        'Architectures: amd64 arm64',
        'Components: main',
        'Description: Lockmaster debian-bookworm stable',
        'Acquire-By-Hash: yes',
        'SHA256:',
        ` ${'a'.repeat(64)} 100 main/binary-amd64/Packages`,
        ` ${'b'.repeat(64)} 20 main/binary-amd64/Packages.gz`,
        'SHA512:',
        ` ${'c'.repeat(128)} 100 main/binary-amd64/Packages`,
        ` ${'d'.repeat(128)} 20 main/binary-amd64/Packages.gz`,
        '',
      ].join('\n'),
    );
  });

  it("se relit à l'identique par le lecteur strict du signataire", () => {
    const parsed = parseRelease(buildRelease(input()));
    expect(parsed.origin).toBe('lockmaster-debian-bookworm');
    expect(parsed.label).toBe('lockmaster-debian-bookworm stable');
    expect(parsed.date).toEqual(DATE);
    expect(parsed.checksums.SHA256.map((c) => c.path)).toEqual([
      'main/binary-amd64/Packages',
      'main/binary-amd64/Packages.gz',
    ]);
  });

  it('omet Codename absent et refuse une liste de fichiers vide', () => {
    expect(buildRelease(input({ codename: null }))).not.toContain('Codename');
    expect(() => buildRelease(input({ files: [] }))).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
  });

  it('refuse une valeur qui ouvrirait un autre champ ou une ligne de somme forgée', () => {
    expect(() => buildRelease(input({ description: 'x\nSuite: testing' }))).toThrow();
    expect(() => buildRelease(input({ origin: 'a b\n' }))).toThrow();
    expect(() => buildRelease(input({ files: [{ ...input().files[0]!, path: '../Packages' }] }))).toThrow();
    expect(() => buildRelease(input({ files: [{ ...input().files[0]!, sha256: 'x' }] }))).toThrow();
    expect(() => buildRelease(input({ files: [input().files[0]!, input().files[0]!] }))).toThrow();
  });

  it('valide chaque architecture et chaque composant, et les chemins sous un composant déclaré', () => {
    const refused = (patch: Partial<ReleaseInput>) =>
      expect(() => buildRelease(input(patch))).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
    refused({ components: ['main contrib'] });
    refused({ components: [] });
    refused({ architectures: ['amd64 i386'] });
    refused({ architectures: [] });
    refused({ architectures: ['amd64', 'amd64'] });
    refused({ files: [{ ...input().files[0]!, path: 'contrib/binary-amd64/Packages' }] });
  });

  it('refuse un Valid-Until qui ne suit pas Date', () => {
    expect(() => buildRelease(input({ validUntil: DATE }))).toThrow(
      expect.objectContaining({ code: 'FORMAT_INVALID' }),
    );
  });

  it('tronque les millisecondes : Date relue égale à la seconde', () => {
    const text = buildRelease(input({ date: new Date('2026-12-26T10:00:00.999Z') }));
    expect(text).toContain('Date: Sat, 26 Dec 2026 10:00:00 UTC');
  });
});
