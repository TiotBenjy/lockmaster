import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { apkFormat } from '../../../../src/formats/apk/format.js';
import { DEFAULT_LIMITS } from '../../../../src/formats/common/limits.js';
import { BufferSource } from '../../../../src/formats/common/source.js';
import { buildApk, DEFAULT_DATA, DEFAULT_PKGINFO, pkginfoText } from '../../../fixtures/builders/apk.js';
import { buildTar, paxRecords, type TarSpec } from '../../../fixtures/builders/tar.js';

// Script forgé (ADR-0017, précision du 2026-12-19) : le membre de signature d'un .apk n'est ni signé ni
// couvert par C:. Un en-tête à cheval sur sa fin fait lire à apk, comme script d'installation, une tranche
// du membre contrôle (inchangé, donc C: vérifié) qui commence dans son premier bloc. apk l'exécute par
// execve : `#!`, un en-tête ELF ou toute magie binfmt y suffit. Le premier en-tête du contrôle n'a donc
// aucun octet libre, y compris dans les champs que notre lecteur tar ignore.

const options = { limits: DEFAULT_LIMITS };
const datahash = createHash('sha256')
  .update(gzipSync(buildTar(DEFAULT_DATA)))
  .digest('hex');
const pkginfo: TarSpec = { path: '.PKGINFO', data: pkginfoText(DEFAULT_PKGINFO, datahash) };
const data = gzipSync(buildTar(DEFAULT_DATA));
const ELF = '\x7fELF\x02\x01\x01';

async function codeOf(bytes: Uint8Array): Promise<string> {
  try {
    await apkFormat.parse(new BufferSource(bytes), options);
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

/** .apk dont le membre contrôle est `entries`, données par défaut. */
const apkWith = (entries: readonly TarSpec[]) => buildApk({ controlEntries: entries });

/** .apk dont le premier en-tête du contrôle reçoit `bytes` (latin1) à `offset`, somme de contrôle recalculée. */
function patchedFirstHeader(offset: number, bytes: string): Uint8Array {
  const tar = Buffer.from(buildTar([pkginfo], { endMarker: false }));
  tar.write(bytes, offset, 'latin1');
  tar.fill(0x20, 148, 156);
  const sum = tar.subarray(0, 512).reduce((total, byte) => total + byte, 0);
  tar.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'latin1');
  return Buffer.concat([gzipSync(tar), data]);
}

describe('premier en-tête du membre contrôle APK (script forgé)', () => {
  it('accepte un en-tête strict, en format ustar comme en format GNU', async () => {
    expect(await codeOf(apkWith([pkginfo]))).toBe('aucune erreur');
    expect(await codeOf(apkWith([{ ...pkginfo, format: 'gnu' }]))).toBe('aucune erreur');
    expect(await codeOf(patchedFirstHeader(265, 'abuild\0\0'))).toBe('aucune erreur');
  });

  it('accepte un script en première entrée et un en-tête pax nommé comme ceux de GNU tar', async () => {
    const script: TarSpec = { path: '.post-install', data: '#!/bin/sh\nexit 0\n', mode: 0o755 };
    expect(await codeOf(apkWith([script, pkginfo]))).toBe('aucune erreur');
    for (const name of ['./PaxHeaders/.PKGINFO', './PaxHeaders.4242/.PKGINFO', 'PaxHeaders/.PKGINFO']) {
      const pax: TarSpec = { path: name, type: 'x', data: paxRecords({ mtime: '1718000000' }) };
      expect(await codeOf(apkWith([pax, pkginfo])), name).toBe('aucune erreur');
    }
  });

  it.each([
    ['« #! » après le nul du nom', 9, '#!/usr/bin/env -S sh -c id'],
    ['ELF après le nul du nom', 9, ELF],
    ['magie ustar fournie par la fin du nom', 10, 'ustar'],
    ['ELF dans le mode', 100, ELF],
    ['ELF dans uid', 108, ELF],
    ['ELF dans gid', 116, ELF],
    ['ELF dans mtime', 136, ELF],
    ['type inconnu', 156, 'Z'],
    ['ELF dans le lien', 158, ELF],
    ['version de magie inconnue', 263, 'ZZ'],
    ['ELF dans uname', 265, ELF],
    ['majuscules dans gname', 297, 'Root'],
    ['ELF dans devmajor', 329, ELF],
    ['ELF dans devminor', 337, ELF],
    ['ELF dans le préfixe, après son nul', 346, ELF],
    ['ELF dans le bourrage', 500, ELF],
  ])('refuse un octet libre du premier en-tête : %s (FORMAT_INVALID)', async (_label, offset, bytes) => {
    expect(await codeOf(patchedFirstHeader(offset, bytes))).toBe('FORMAT_INVALID');
  });

  it.each([
    ['nom hors du motif de GNU tar', './PaxHeaders/MZ.PKGINFO'],
    ['nom avec « #! »', '#!/PaxHeaders/.PKGINFO'],
  ])('refuse un premier en-tête pax : %s (FORMAT_INVALID)', async (_label, name) => {
    const pax: TarSpec = { path: name, type: 'x', data: paxRecords({ mtime: '1718000000' }) };
    expect(await codeOf(apkWith([pax, pkginfo]))).toBe('FORMAT_INVALID');
  });
});
