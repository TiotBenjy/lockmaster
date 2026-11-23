import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { FormatError } from '../../../../src/formats/common/errors.js';
import { parseTar } from '../../../../src/formats/common/tar.js';
import { isCanonicalTar, writeCanonicalTar } from '../../../../src/formats/common/tar-canonical.js';
import { buildTar } from '../../../fixtures/builders/tar.js';

// Tar canonique (contenus présentés au signataire, publication APK) : en-têtes ustar aux champs fixes,
// bourrage nul, aucun en-tête étendu, et la magie « ustar » nulle part ailleurs qu'aux en-têtes. apk lit
// les membres gzip d'un .apk comme un seul flux tar : un décalage introduit par un membre non signé ne
// doit jamais faire apparaître un autre en-tête dans le membre signé (ADR-0009).

const options = { maxEntries: 10, maxEntryBytes: 1 << 20, maxExtendedHeaderBytes: 1 << 16, signal: undefined };
const ENTRIES = [
  { path: '.PKGINFO', mode: 0o644, data: Buffer.from('pkgname = hello\n') },
  { path: '.post-install', mode: 0o755, data: Buffer.from('#!/bin/sh\nexit 0\n') },
];

describe('writeCanonicalTar', () => {
  it('écrit un tar que le lecteur relit à l identique, avec ou sans blocs de fin', () => {
    for (const endMarker of [true, false]) {
      const bytes = writeCanonicalTar(ENTRIES, { endMarker });
      const entries = parseTar(bytes, { ...options, requireEndMarker: endMarker });
      expect(entries.map(({ path, mode, data }) => ({ path, mode, data: Buffer.from(data) }))).toEqual(ENTRIES);
      expect(bytes.length).toBe(4 * 512 + (endMarker ? 1024 : 0));
    }
  });

  it('fixe chaque champ : propriétaire root, date nulle, magie POSIX', () => {
    const header = Buffer.from(writeCanonicalTar([ENTRIES[0]!], { endMarker: false }).subarray(0, 512));
    expect(header.subarray(100, 108).toString()).toBe('0000644\0');
    expect(header.subarray(108, 124).toString()).toBe('0000000\x000000000\0');
    expect(header.subarray(136, 148).toString()).toBe('00000000000\0');
    expect(header.subarray(257, 265).toString()).toBe('ustar\x0000');
    expect(header.subarray(265, 269).toString()).toBe('root');
  });

  it.each([
    ['chemin avec /', { path: 'usr/bin/x', mode: 0o644, data: Buffer.alloc(0) }],
    ['chemin vide', { path: '', mode: 0o644, data: Buffer.alloc(0) }],
    ['chemin de 100 octets', { path: 'a'.repeat(100), mode: 0o644, data: Buffer.alloc(0) }],
    ['mode setuid', { path: 'x', mode: 0o4755, data: Buffer.alloc(0) }],
  ])('refuse une entrée non canonique : %s', (_label, entry) => {
    expect(() => writeCanonicalTar([entry], { endMarker: true })).toThrow(FormatError);
  });
});

describe('isCanonicalTar', () => {
  const canonical = writeCanonicalTar(ENTRIES, { endMarker: false });
  const read = (bytes: Uint8Array) => parseTar(bytes, { ...options, requireEndMarker: false });

  it('accepte exactement la forme canonique', () => {
    expect(isCanonicalTar(canonical, read(canonical), { endMarker: false })).toBe(true);
    expect(isCanonicalTar(canonical, read(canonical), { endMarker: true })).toBe(false);
  });

  it('refuse un en-tête caché dans le bourrage', () => {
    const forged = Buffer.from(canonical);
    forged.write('APKINDEX', 512 + 100);
    expect(isCanonicalTar(forged, read(forged), { endMarker: false })).toBe(false);
  });

  it('refuse des octets non lus dans un en-tête (fin du champ nom, champs inutilisés)', () => {
    const forged = Buffer.from(buildTar([{ path: '.PKGINFO', data: 'pkgname = hello\n' }], { endMarker: false }));
    expect(isCanonicalTar(forged, read(forged), { endMarker: false })).toBe(false);
  });

  it('refuse la magie « ustar » dans un contenu, à tout décalage', () => {
    for (const shift of [0, 1, 255, 511]) {
      const entries = [{ path: '.post-install', mode: 0o755, data: Buffer.from(`${'#'.repeat(shift)}ustar\n`) }];
      const bytes = writeCanonicalTar(entries, { endMarker: false });
      expect(isCanonicalTar(bytes, read(bytes), { endMarker: false })).toBe(false);
    }
  });

  it('accepte tout contenu sans « ustar » et le relit à l identique (propriété)', () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 2000 }), (data) => {
        fc.pre(!Buffer.from(data).includes('ustar'));
        const bytes = writeCanonicalTar([{ path: 'DESCRIPTION', mode: 0o644, data }], { endMarker: true });
        const entries = parseTar(bytes, { ...options, requireEndMarker: true });
        return isCanonicalTar(bytes, entries, { endMarker: true });
      }),
    );
  });
});
