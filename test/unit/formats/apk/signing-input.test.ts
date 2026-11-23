import { gzipSync } from 'node:zlib';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { readApkControlMember, readApkIndexArchive } from '../../../../src/formats/apk/signing-input.js';
import { FormatError } from '../../../../src/formats/common/errors.js';
import { DEFAULT_LIMITS } from '../../../../src/formats/common/limits.js';
import { DEFAULT_PKGINFO, pkginfoText } from '../../../fixtures/builders/apk.js';
import { buildTar, type TarSpec } from '../../../fixtures/builders/tar.js';

// Contenus présentés au signataire pour une signature RSA APK (ADR-0009, docs/03 §4.3) : le membre
// contrôle compressé d'un .apk (apk-package) et le flux gzip n°2 d'APKINDEX.tar.gz (apk-index). Chaque
// lecteur exige un seul membre gzip couvrant tout le contenu et une structure exacte.

const options = { limits: DEFAULT_LIMITS };
const DATAHASH = 'd'.repeat(64);

async function codeOf(promise: Promise<unknown>): Promise<string | undefined> {
  try {
    await promise;
  } catch (error) {
    return error instanceof FormatError ? error.code : String(error);
  }
  return undefined;
}

const control = (entries: readonly TarSpec[]) => gzipSync(buildTar(entries, { endMarker: false }));
const pkginfo = (lines = DEFAULT_PKGINFO) => ({ path: '.PKGINFO', data: pkginfoText(lines, DATAHASH) });

describe('readApkControlMember', () => {
  it('lit le nom du paquet dans .PKGINFO', async () => {
    const member = control([pkginfo(), { path: '.post-install', data: '#!/bin/sh\n', mode: 0o755 }]);
    expect(await readApkControlMember(member, options)).toEqual({ name: 'hello' });
  });

  it.each([
    ['membre de signature', control([{ path: '.SIGN.RSA256.k.rsa.pub', data: 'x' }])],
    ['fichier de données', control([pkginfo(), { path: 'usr/bin/x', data: 'x' }])],
    ['.PKGINFO absent', control([{ path: '.post-install', data: '#!/bin/sh\n' }])],
    ['.PKGINFO en double', control([pkginfo(), pkginfo()])],
    ['pkgname absent', control([pkginfo(DEFAULT_PKGINFO.filter(([key]) => key !== 'pkgname'))])],
    ['deux membres gzip', Buffer.concat([control([pkginfo()]), control([pkginfo()])])],
    ['octets après le membre', Buffer.concat([control([pkginfo()]), Buffer.from([0])])],
    ['pas du gzip', Buffer.from('pkgname = hello\n')],
  ])('refuse : %s', async (_label, bytes) => {
    expect(await codeOf(readApkControlMember(bytes, options))).toMatch(/^FORMAT_/);
  });
});

const BLOCK_HELLO = 'C:Q1aaaaaaaaaaaaaaaaaaaaaaaaaaa=\nP:hello\nV:2.10-r3\nA:x86_64\nS:1234\nI:42\nT:demo\n';
const BLOCK_WORLD = 'C:Q1bbbbbbbbbbbbbbbbbbbbbbbbbbb=\nP:world\nV:1.0-r0\nA:x86_64\nS:10\nI:4\nT:demo\n';
const indexArchive = (entries: readonly TarSpec[], endMarker = true) => gzipSync(buildTar(entries, { endMarker }));
const description = { path: 'DESCRIPTION', data: 'lockmaster alpine-3 stable' };
const apkindex = (text: string) => ({ path: 'APKINDEX', data: text });

describe('readApkIndexArchive', () => {
  it("rend les noms P: de chaque bloc de l'APKINDEX", async () => {
    const bytes = indexArchive([description, apkindex(`${BLOCK_HELLO}\n${BLOCK_WORLD}\n`)]);
    expect(await readApkIndexArchive(bytes, options)).toEqual({ names: ['hello', 'world'] });
  });

  it('accepte un index sans paquet', async () => {
    expect(await readApkIndexArchive(indexArchive([description, apkindex('')]), options)).toEqual({ names: [] });
  });

  it.each([
    ['DESCRIPTION absent', indexArchive([apkindex(`${BLOCK_HELLO}\n`)])],
    ['ordre inversé', indexArchive([apkindex(`${BLOCK_HELLO}\n`), description])],
    ['entrée en trop', indexArchive([description, apkindex(`${BLOCK_HELLO}\n`), { path: 'evil', data: 'x' }])],
    ['entrée de signature', indexArchive([{ path: '.SIGN.RSA256.k.rsa.pub', data: 'x' }, description])],
    ['APKINDEX en lien symbolique', indexArchive([description, { path: 'APKINDEX', type: '2', linkTarget: 'x' }])],
    ['bloc de fin absent', indexArchive([description, apkindex(`${BLOCK_HELLO}\n`)], false)],
    ['bloc sans P:', indexArchive([description, apkindex(BLOCK_HELLO.replace('P:hello\n', ''))])],
    ['lettre répétée', indexArchive([description, apkindex(`${BLOCK_HELLO}P:openssl\n`)])],
    ['ligne sans lettre', indexArchive([description, apkindex(`${BLOCK_HELLO}pas une ligne\n`)])],
    ['caractère de contrôle', indexArchive([description, apkindex(BLOCK_HELLO.replace('demo', 'de\u0007mo'))])],
    ['fins de ligne CRLF', indexArchive([description, apkindex(BLOCK_HELLO.replaceAll('\n', '\r\n'))])],
    ['nom de paquet invalide', indexArchive([description, apkindex(BLOCK_HELLO.replace('P:hello', 'P:../x'))])],
    ['UTF-8 invalide', indexArchive([description, { path: 'APKINDEX', data: Buffer.from([0x50, 0x3a, 0xff, 0x0a]) }])],
    ['deux membres gzip', Buffer.concat([indexArchive([description]), indexArchive([apkindex('')])])],
    ['octets après le membre', Buffer.concat([indexArchive([description, apkindex('')]), Buffer.from([0])])],
  ])('refuse : %s', async (_label, bytes) => {
    expect(await codeOf(readApkIndexArchive(bytes, options))).toMatch(/^FORMAT_/);
  });

  it('une entrée quelconque lève au plus une FormatError (propriété)', async () => {
    await fc.assert(
      fc.asyncProperty(fc.uint8Array({ maxLength: 600 }), async (bytes) => {
        for (const read of [readApkIndexArchive, readApkControlMember]) {
          await read(gzipSync(bytes), options).catch((error: unknown) => expect(error).toBeInstanceOf(FormatError));
        }
      }),
    );
  });
});
