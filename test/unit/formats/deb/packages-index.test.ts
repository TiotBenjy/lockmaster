import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { parseControl } from '#formats/deb/control.js';
import { buildPackagesIndex, type DebIndexEntry } from '#formats/deb/packages-index.js';

// Fichier Packages (docs/03 §2.1 et §2.3) : strophes construites depuis une liste de champs autorisés,
// jamais par recopie du contrôle ; recherche des champs insensible à la casse ; champs que l'archive écrit
// elle-même ajoutés par Lockmaster seul ; tri et octets déterministes.

const entry = (control: Record<string, string>, patch: Partial<DebIndexEntry> = {}): DebIndexEntry => ({
  control: {
    Package: 'acme-tool',
    Version: '1.2-1',
    Architecture: 'amd64',
    Maintainer: 'Acme <ops@acme.example>',
    Description: 'outil interne\n une description longue\n .\n suite',
    ...control,
  },
  filename: 'pool/main/a/acme-tool/acme-tool_1.2-1_amd64.deb',
  size: 1234,
  digests: { md5: 'a'.repeat(32), sha1: 'b'.repeat(40), sha256: 'c'.repeat(64), sha512: 'd'.repeat(128) },
  ...patch,
});

describe('buildPackagesIndex', () => {
  it("écrit une strophe par paquet dans l'ordre canonique, avec Filename, Size et empreintes", () => {
    const text = buildPackagesIndex([
      entry({ Depends: 'libc6 (>= 2.36)', 'Installed-Size': '42', Section: 'admin', Priority: 'optional' }),
    ]);
    expect(text).toBe(
      [
        'Package: acme-tool',
        'Version: 1.2-1',
        'Installed-Size: 42',
        'Maintainer: Acme <ops@acme.example>',
        'Architecture: amd64',
        'Depends: libc6 (>= 2.36)',
        'Description: outil interne',
        ' une description longue',
        ' .',
        ' suite',
        'Section: admin',
        'Priority: optional',
        'Filename: pool/main/a/acme-tool/acme-tool_1.2-1_amd64.deb',
        'Size: 1234',
        `MD5sum: ${'a'.repeat(32)}`,
        `SHA1: ${'b'.repeat(40)}`,
        `SHA256: ${'c'.repeat(64)}`,
        `SHA512: ${'d'.repeat(128)}`,
        '',
      ].join('\n'),
    );
  });

  it('ne recopie aucun champ hors de la liste blanche, quelle que soit la casse', () => {
    const text = buildPackagesIndex([
      entry({ 'X-Evil': 'oui', Essential: 'yes', 'Python-Version': '3', depends: 'libc6', HOMEPAGE: 'https://x' }),
    ]);
    expect(text).not.toMatch(/X-Evil|Essential|Python-Version/);
    expect(text).toContain('\nDepends: libc6\n');
    expect(text).toContain('\nHomepage: https://x\n');
  });

  it("refuse un champ réservé à l'archive dans le contrôle, quelle que soit la casse", () => {
    for (const field of ['Filename', 'filename', 'SHA256', 'md5SUM', 'Size', 'Description-md5', 'Status']) {
      expect(() => buildPackagesIndex([entry({ [field]: 'x' })])).toThrow(
        expect.objectContaining({ code: 'FORMAT_INVALID' }),
      );
    }
  });

  it('refuse un champ de contrôle en double par la casse', () => {
    expect(() => buildPackagesIndex([entry({ Depends: 'a', DEPENDS: 'b' })])).toThrow(
      expect.objectContaining({ code: 'FORMAT_INVALID' }),
    );
  });

  it('refuse une valeur qui injecterait une autre ligne ou un caractère de contrôle', () => {
    for (const value of ['libc6\nFilename: ../../etc/passwd', 'a\rb', 'a\u0000b', 'x\n\n y']) {
      expect(() => buildPackagesIndex([entry({ Depends: value })])).toThrow();
    }
  });

  it('revalide nom, version et architecture, et refuse un champ mono-ligne écrit sur plusieurs lignes', () => {
    const refused = (control: Record<string, string>) =>
      expect(() => buildPackagesIndex([entry(control)])).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
    refused({ Package: 'Acme_Tool' });
    refused({ Version: 'pas une version' });
    refused({ Architecture: 'AMD64' });
    for (const field of [
      'Package',
      'Version',
      'Architecture',
      'Maintainer',
      'Section',
      'Priority',
      'Homepage',
      'Source',
    ]) {
      refused({ [field]: 'valeur\n suite' });
    }
  });

  it("n'accepte que les valeurs connues de Multi-Arch", () => {
    for (const value of ['same', 'foreign', 'allowed', 'no']) {
      expect(buildPackagesIndex([entry({ 'Multi-Arch': value })])).toContain(`Multi-Arch: ${value}`);
    }
    expect(() => buildPackagesIndex([entry({ 'Multi-Arch': 'everywhere' })])).toThrow(
      expect.objectContaining({ code: 'FORMAT_INVALID' }),
    );
  });

  it('refuse un chemin ou une empreinte mal formés', () => {
    expect(() => buildPackagesIndex([entry({}, { filename: '../x.deb' })])).toThrow();
    expect(() =>
      buildPackagesIndex([entry({}, { digests: { ...entry({}).digests, sha256: 'Z'.repeat(64) } })]),
    ).toThrow();
    expect(() => buildPackagesIndex([entry({}, { size: -1 })])).toThrow();
  });

  it('trie par nom, version dpkg puis architecture, et sépare les strophes par une ligne vide', () => {
    const text = buildPackagesIndex([
      entry({ Package: 'zeta', Version: '1.0' }),
      entry({ Package: 'acme-tool', Version: '1.10-1' }),
      entry({ Package: 'acme-tool', Version: '1:0.1' }),
      entry({ Package: 'acme-tool', Version: '1.9-1', Architecture: 'all' }),
      entry({ Package: 'acme-tool', Version: '1.9-1', Architecture: 'amd64' }),
    ]);
    const order = [...text.matchAll(/^Package: (.*)\nVersion: (.*)\n(?:.*\n)*?Architecture: (.*)$/gm)].map(
      (m) => `${m[1]} ${m[2]} ${m[3]}`,
    );
    expect(order).toEqual([
      'acme-tool 1.9-1 all',
      'acme-tool 1.9-1 amd64',
      'acme-tool 1.10-1 amd64',
      'acme-tool 1:0.1 amd64',
      'zeta 1.0 amd64',
    ]);
    expect(text.split('\n\n')).toHaveLength(5);
  });

  it('rend une chaîne vide pour un canal sans paquet', () => {
    expect(buildPackagesIndex([])).toBe('');
  });

  it('chaque strophe se relit par le lecteur strict (aucune injection possible)', () => {
    const value = fc.string({ minLength: 1, maxLength: 40 });
    fc.assert(
      fc.property(value, value, (homepage, section) => {
        let text: string;
        try {
          text = buildPackagesIndex([entry({ Homepage: homepage, Section: section })]);
        } catch {
          return;
        }
        const stanza = parseControl(new TextEncoder().encode(text), DEFAULT_LIMITS);
        expect(stanza.get('Filename')).toBe('pool/main/a/acme-tool/acme-tool_1.2-1_amd64.deb');
        expect(stanza.get('SHA256')).toBe('c'.repeat(64));
      }),
    );
  });

  it("est déterministe : même entrée, mêmes octets, quel que soit l'ordre d'arrivée", () => {
    const a = entry({ Package: 'a1' });
    const b = entry({ Package: 'b1' });
    expect(buildPackagesIndex([a, b])).toBe(buildPackagesIndex([b, a]));
  });
});
