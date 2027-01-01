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
    });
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
    ['version trop longue pour le journal', { version: '1'.repeat(300) }],
    ['architecture trop longue pour le journal', { arch: 'x'.repeat(33) }],
    ['nom invalide', { name: '../hello' }],
  ])('refuse : %s', (_label, spec) => {
    expect(codeOf(() => claims(buildMainHeader(spec)))).toBe('FORMAT_INVALID');
  });

  it('s arrête sur une demande annulée', () => {
    const signal = AbortSignal.abort();
    expect(codeOf(() => readRpmHeaderClaims(buildMainHeader(), { ...options, signal }))).toBe('FORMAT_ABORTED');
  });
});
