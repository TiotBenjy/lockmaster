import { describe, expect, it } from 'vitest';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { readRpmHeaderClaims } from '#formats/rpm/signing-input.js';
import { buildMainHeader, type RpmSpec, TYPE } from '#test/fixtures/builders/rpm.js';

const options = { limits: DEFAULT_LIMITS };
const claims = (bytes: Uint8Array) => readRpmHeaderClaims(bytes, options);

function codeOf(action: () => unknown): string {
  try {
    action();
    return 'aucune erreur';
  } catch (error) {
    return error instanceof FormatError ? error.code : String(error);
  }
}

describe('en-tête RPM présenté au signataire', () => {
  it('rend le nom, la version, l architecture et les noms remplacés', () => {
    expect(claims(buildMainHeader({ epoch: 2 }))).toEqual({
      name: 'hello',
      version: '2:2.10-3.el9',
      arch: 'x86_64',
      obsoletes: ['hello-legacy'],
      payloadDigests: { sha256: expect.stringMatching(/^[0-9a-f]{64}$/) },
    });
  });

  it('rend chaque empreinte de payload, à journaliser : le signataire ne voit pas le payload', () => {
    const tags = [
      { tag: 5097, type: TYPE.STRING_ARRAY, value: ['a'.repeat(64)] },
      { tag: 5122, type: TYPE.STRING, value: 'b'.repeat(128) },
    ];
    expect(claims(buildMainHeader({ tags })).payloadDigests).toMatchObject({
      sha256Alt: 'a'.repeat(64),
      sha512Alt: 'b'.repeat(128),
    });
  });

  it('borne le nombre d Obsoletes', () => {
    const obsoleting = (count: number): RpmSpec => ({
      tags: [
        { tag: 1090, type: TYPE.STRING_ARRAY, value: Array.from({ length: count }, (_, index) => `old-${index}`) },
        { tag: 1114, type: TYPE.INT32, value: Array.from({ length: count }, () => 0) },
        { tag: 1115, type: TYPE.STRING_ARRAY, value: Array.from({ length: count }, () => '') },
      ],
    });
    expect(claims(buildMainHeader(obsoleting(1000))).obsoletes).toHaveLength(1000);
    expect(codeOf(() => claims(buildMainHeader(obsoleting(1001))))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('refuse un en-tête tronqué, suivi d octets ou sans sa magie', () => {
    const header = buildMainHeader();
    expect(codeOf(() => claims(header.subarray(0, header.length - 1)))).toBe('FORMAT_TRUNCATED');
    expect(codeOf(() => claims(Buffer.concat([header, Uint8Array.of(0)])))).toBe('FORMAT_INVALID');
    expect(codeOf(() => claims(Buffer.concat([header, header])))).toBe('FORMAT_INVALID');
    expect(codeOf(() => claims(header.subarray(8)))).toBe('FORMAT_INVALID');
  });

  it.each<[string, RpmSpec]>([
    ['paquet source (SOURCEPACKAGE)', { tags: [{ tag: 1106, type: TYPE.INT32, value: 1 }] }],
    ['paquet source (sans SOURCERPM)', { omit: [1044] }],
    ['payload non lié : PAYLOADDIGEST absent', { omit: [5092, 5093] }],
    ['payload non lié : PAYLOADDIGESTALGO absent', { omit: [5093] }],
    ['empreinte du payload en SHA-1', { tags: [{ tag: 5093, type: TYPE.INT32, value: 2 }] }],
    ['empreinte du payload mal formée', { tags: [{ tag: 5092, type: TYPE.STRING_ARRAY, value: ['abc'] }] }],
    ['architecture trop longue pour le journal', { arch: 'x'.repeat(33) }],
    ['nom invalide', { name: '../hello' }],
    [
      'deux PAYLOADDIGESTALT',
      { tags: [{ tag: 5097, type: TYPE.STRING_ARRAY, value: ['a'.repeat(64), 'b'.repeat(64)] }] },
    ],
    ['PAYLOADDIGESTALT mal formé', { tags: [{ tag: 5097, type: TYPE.STRING_ARRAY, value: ['abc'] }] }],
    ['Obsoletes en dépendance riche', { tags: [{ tag: 1090, type: TYPE.STRING_ARRAY, value: ['(hello or acme)'] }] }],
    ['Obsoletes d un chemin', { tags: [{ tag: 1090, type: TYPE.STRING_ARRAY, value: ['/usr/bin/hello'] }] }],
  ])('refuse : %s', (_label, spec) => {
    expect(codeOf(() => claims(buildMainHeader(spec)))).toBe('FORMAT_INVALID');
  });

  it('refuse une version trop longue pour le journal', () => {
    expect(codeOf(() => claims(buildMainHeader({ version: '1'.repeat(300) })))).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('refuse une version proche de la borne que son epoch rend trop longue pour le journal', () => {
    // Nom du fichier publié : `a-<version>-1.x.rpm`, 255 octets au plus, sans l'epoch ; journal : 256.
    const version = '1'.repeat(243);
    const withEpoch = (epoch: number): RpmSpec => ({ name: 'a', version, release: '1', arch: 'x', epoch });
    expect(claims(buildMainHeader(withEpoch(1_000_000_000))).version).toHaveLength(256);
    expect(codeOf(() => claims(buildMainHeader({ ...withEpoch(1_000_000_000), release: '12' })))).toBe(
      'FORMAT_INVALID',
    );
  });

  it('s arrête sur une demande annulée', () => {
    const signal = AbortSignal.abort();
    expect(codeOf(() => readRpmHeaderClaims(buildMainHeader(), { ...options, signal }))).toBe('FORMAT_ABORTED');
  });
});
