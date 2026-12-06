import { gzipSync } from 'node:zlib';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { readApkControlMember, readApkIndexArchive } from '../../../../src/formats/apk/signing-input.js';
import { FormatError } from '../../../../src/formats/common/errors.js';
import { DEFAULT_LIMITS } from '../../../../src/formats/common/limits.js';
import { writeCanonicalTar } from '../../../../src/formats/common/tar-canonical.js';
import { DEFAULT_PKGINFO, pkginfoText, signablePkginfoText } from '../../../fixtures/builders/apk.js';
import { buildTar } from '../../../fixtures/builders/tar.js';

// Contenus présentés au signataire pour une signature RSA APK (ADR-0009, docs/03 §4.3) : le membre
// contrôle compressé d'un .apk (apk-package) et le flux gzip n°2 d'APKINDEX.tar.gz (apk-index). Chaque
// lecteur exige un seul membre gzip couvrant tout le contenu, un tar canonique et une structure exacte.
// apk-tools lit tous les membres comme un seul flux tar : rien dans le membre signé ne doit pouvoir être
// relu comme un autre en-tête après un décalage introduit par le membre de signature.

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

type Entry = { path: string; data: string | Buffer; mode?: number };
const canon = (entries: readonly Entry[], endMarker: boolean) =>
  gzipSync(
    writeCanonicalTar(
      entries.map(({ path, data, mode }) => ({ path, mode: mode ?? 0o644, data: Buffer.from(data) })),
      { endMarker },
    ),
  );
const control = (entries: readonly Entry[]) => canon(entries, false);
const pkginfo = (lines = DEFAULT_PKGINFO): Entry => ({
  path: '.PKGINFO',
  data: signablePkginfoText(lines, DATAHASH),
});

describe('readApkControlMember', () => {
  it('rend le nom du paquet et les noms revendiqués (provides versionnés hors espace de noms, replaces)', async () => {
    const member = control([pkginfo(), { path: '.post-install', data: '#!/bin/sh\n', mode: 0o755 }]);
    expect(await readApkControlMember(member, options)).toEqual({
      packages: ['hello'],
      names: ['hello', 'hello-legacy'],
    });
    const provides = control([pkginfo([...DEFAULT_PKGINFO, ['provides', 'openssl=99.0-r0'], ['provides', 'virt']])]);
    expect((await readApkControlMember(provides, options)).names).toEqual(['hello', 'openssl', 'hello-legacy']);
  });

  it.each([
    ['membre de signature', control([{ path: '.SIGN.RSA256.k.rsa.pub', data: 'x' }])],
    ['fichier de données', control([pkginfo(), { path: 'x', data: 'x' }])],
    ['.PKGINFO absent', control([{ path: '.post-install', data: '#!/bin/sh\n' }])],
    ['.PKGINFO en double', control([pkginfo(), pkginfo()])],
    ['pkgname absent', control([pkginfo(DEFAULT_PKGINFO.filter(([key]) => key !== 'pkgname'))])],
    ['deux membres gzip', Buffer.concat([control([pkginfo()]), control([pkginfo()])])],
    ['octets après le membre', Buffer.concat([control([pkginfo()]), Buffer.from([0])])],
    ['pas du gzip', Buffer.from('pkgname = hello\n')],
    ['tar non canonique (champs écrits autrement)', gzipSync(buildTar([pkginfo()], { endMarker: false }))],
  ])('refuse : %s', async (_label, bytes) => {
    expect(await codeOf(readApkControlMember(bytes, options))).toMatch(/^FORMAT_/);
  });

  it('refuse un .PKGINFO caché dans un script (lecture décalée par le membre de signature)', async () => {
    const hidden = Buffer.from(
      writeCanonicalTar(
        [pkginfo([['pkgname', 'openssl'], ...DEFAULT_PKGINFO.slice(1)])].map(({ path, data }) => ({
          path,
          mode: 0o644,
          data: Buffer.from(data),
        })),
        { endMarker: false },
      ),
    );
    const member = control([pkginfo(), { path: '.post-install', data: hidden, mode: 0o755 }]);
    expect(await codeOf(readApkControlMember(member, options))).toBe('FORMAT_INVALID');
  });

  // Un en-tête `.PKGINFO` à cheval sur la frontière du membre de signature fait lire à apk une tranche
  // quelconque du membre signé comme .PKGINFO, où la dernière valeur d'une clé l'emporte : aucun autre
  // fichier de contrôle ne doit contenir une ligne lisible comme une clé de .PKGINFO.
  it.each([
    ['pkgname', '#!/bin/sh\necho ok\npkgname = openssl\n'],
    ['datahash en première ligne', `datahash = ${'e'.repeat(64)}\n#!/bin/sh\n`],
    ['sans saut de ligne final', '#!/bin/sh\nreplaces = busybox'],
  ])('refuse un script contenant une ligne de .PKGINFO : %s', async (_label, script) => {
    const member = control([pkginfo(), { path: '.post-install', data: script, mode: 0o755 }]);
    expect(await codeOf(readApkControlMember(member, options))).toBe('FORMAT_INVALID');
  });

  // apk lit aussi le dernier segment d'une tranche sans saut de ligne (apk_istream_get_delim) : une ligne
  // revendiquée tronquée (`pkgname = nginx-acme` lu `pkgname = nginx`) doit faire tomber apk sur un bloc
  // non nul sans magie, donc être suivie d'au moins 769 octets dans .PKGINFO.
  it.each([
    ['replaces en fin de .PKGINFO', pkginfoText(DEFAULT_PKGINFO, DATAHASH)],
    [
      'pkgname en dernière ligne',
      `${pkginfoText(DEFAULT_PKGINFO.slice(1), DATAHASH)}# ${'-'.repeat(800)}\npkgname = hello\n`,
    ],
    [
      'provides moins de 769 octets avant la fin',
      `${pkginfoText(DEFAULT_PKGINFO, DATAHASH)}# ${'-'.repeat(800)}\nprovides = x=1\n# ${'-'.repeat(700)}\n`,
    ],
  ])('refuse une ligne revendiquée trop proche de la fin de .PKGINFO : %s', async (_label, text) => {
    const member = control([{ path: '.PKGINFO', data: text }]);
    expect(await codeOf(readApkControlMember(member, options))).toBe('FORMAT_INVALID');
  });

  // Les 769 octets doivent être non nuls : apk lit un bloc nul comme une fin d'archive, pas comme une
  // erreur, et la tranche tronquée (`pkgname = nginx`) serait alors acceptée. Aucun octet nul n'est admis
  // dans .PKGINFO, commentaires compris.
  it.each([
    [
      'commentaire nul après la dernière ligne revendiquée',
      `${pkginfoText(DEFAULT_PKGINFO, DATAHASH)}#${'\0'.repeat(900)}\n`,
    ],
    ['octet nul dans le commentaire final', `${signablePkginfoText(DEFAULT_PKGINFO, DATAHASH)}# a\0b\n`],
  ])('refuse un octet nul dans .PKGINFO : %s', async (_label, text) => {
    const member = control([{ path: '.PKGINFO', data: text }]);
    expect(await codeOf(readApkControlMember(member, options))).toBe('FORMAT_INVALID');
  });

  // apk-package et apk-index partagent la clé du dépôt : un en-tête `APKINDEX` à cheval sur la frontière
  // ferait lire le membre contrôle signé comme un APKINDEX. Aucun fichier de contrôle ne contient une ligne
  // lisible comme une ligne d'APKINDEX (`X:valeur`).
  it.each([
    ['P:', '#!/bin/sh\necho ok\nP:openssl\n'],
    ['première ligne', 'V:99\n#!/bin/sh\n'],
    ['sans saut de ligne final', '#!/bin/sh\nC:Q1aaaa='],
  ])("refuse un script contenant une ligne d'APKINDEX : %s", async (_label, script) => {
    const member = control([pkginfo(), { path: '.post-install', data: script, mode: 0o755 }]);
    expect(await codeOf(readApkControlMember(member, options))).toBe('FORMAT_INVALID');
  });

  it('accepte un script dont les lignes ne sont pas des clés de .PKGINFO', async () => {
    const script =
      '#!/bin/sh\nx=1\n[ "$x" = 1 ] && echo ok\n  pkgname = indenté\n# pkgname = commentaire\necho P:ok\n  V:1\n';
    const member = control([pkginfo(), { path: '.post-install', data: script, mode: 0o755 }]);
    expect((await readApkControlMember(member, options)).packages).toEqual(['hello']);
  });
});

const BLOCK_HELLO = 'C:Q1aaaaaaaaaaaaaaaaaaaaaaaaaaa=\nP:hello\nV:2.10-r3\nA:x86_64\nS:1234\nI:42\nT:demo\n';
const BLOCK_WORLD = 'C:Q1bbbbbbbbbbbbbbbbbbbbbbbbbbb=\nP:world\nV:1.0-r0\nA:x86_64\nS:10\nI:4\nT:demo\n';
const indexArchive = (entries: readonly Entry[]) => canon(entries, true);
const description: Entry = { path: 'DESCRIPTION', data: 'lockmaster alpine-3 stable' };
const apkindex = (text: string): Entry => ({ path: 'APKINDEX', data: text });

describe('readApkIndexArchive', () => {
  it("rend les paquets et les noms revendiqués de chaque bloc de l'APKINDEX", async () => {
    const world = BLOCK_WORLD.replace(
      'T:demo\n',
      'T:demo\np:so:libw.so.1=1 cmd:w=1.0-r0 wv openssl=99.0-r0\nr:old-world\n',
    );
    const bytes = indexArchive([description, apkindex(`${BLOCK_HELLO}\n${world}\n`)]);
    expect(await readApkIndexArchive(bytes, options)).toEqual({
      packages: ['hello', 'world'],
      names: ['hello', 'world', 'openssl', 'old-world'],
    });
  });

  it('accepte un index sans paquet', async () => {
    const bytes = indexArchive([description, apkindex('')]);
    expect(await readApkIndexArchive(bytes, options)).toEqual({ packages: [], names: [] });
  });

  it.each([
    ['DESCRIPTION absent', indexArchive([apkindex(`${BLOCK_HELLO}\n`)])],
    ['ordre inversé', indexArchive([apkindex(`${BLOCK_HELLO}\n`), description])],
    ['entrée en trop', indexArchive([description, apkindex(`${BLOCK_HELLO}\n`), { path: 'evil', data: 'x' }])],
    ['entrée de signature', indexArchive([{ path: '.SIGN.RSA256.k.rsa.pub', data: 'x' }, description])],
    [
      'APKINDEX en lien symbolique',
      gzipSync(buildTar([description, { path: 'APKINDEX', type: '2', linkTarget: 'x' }])),
    ],
    ['bloc de fin absent', canon([description, apkindex(`${BLOCK_HELLO}\n`)], false)],
    ['bloc sans P:', indexArchive([description, apkindex(BLOCK_HELLO.replace('P:hello\n', ''))])],
    ['lettre répétée', indexArchive([description, apkindex(`${BLOCK_HELLO}P:openssl\n`)])],
    ['ligne sans lettre', indexArchive([description, apkindex(`${BLOCK_HELLO}pas une ligne\n`)])],
    ['caractère de contrôle', indexArchive([description, apkindex(BLOCK_HELLO.replace('demo', 'de\u0007mo'))])],
    ['fins de ligne CRLF', indexArchive([description, apkindex(BLOCK_HELLO.replaceAll('\n', '\r\n'))])],
    ['nom de paquet invalide', indexArchive([description, apkindex(BLOCK_HELLO.replace('P:hello', 'P:../x'))])],
    ['p: en conflit', indexArchive([description, apkindex(`${BLOCK_HELLO}p:!openssl\n`)])],
    ['UTF-8 invalide', indexArchive([description, { path: 'APKINDEX', data: Buffer.from([0x50, 0x3a, 0xff, 0x0a]) }])],
    ['deux membres gzip', Buffer.concat([canon([description], false), indexArchive([apkindex('')])])],
    ['octets après le membre', Buffer.concat([indexArchive([description, apkindex('')]), Buffer.from([0])])],
    ['tar non canonique (champs écrits autrement)', gzipSync(buildTar([description, apkindex('')]))],
    ['magie ustar dans une description', indexArchive([description, apkindex(BLOCK_HELLO.replace('demo', 'mustard'))])],
  ])('refuse : %s', async (_label, bytes) => {
    expect(await codeOf(readApkIndexArchive(bytes, options))).toMatch(/^FORMAT_/);
  });

  it('refuse un en-tête APKINDEX caché dans le bourrage de DESCRIPTION', async () => {
    const tar = Buffer.from(
      writeCanonicalTar(
        [
          { path: 'DESCRIPTION', mode: 0o644, data: Buffer.from('x') },
          { path: 'APKINDEX', mode: 0o644, data: Buffer.alloc(0) },
        ],
        { endMarker: true },
      ),
    );
    const hidden = Buffer.from(
      writeCanonicalTar([{ path: 'APKINDEX', mode: 0o644, data: Buffer.from('P:openssl\n') }], {
        endMarker: false,
      }),
    );
    // Contenu « x » à l'octet 512 : l'en-tête caché occupe les 511 octets de bourrage qui suivent.
    hidden.subarray(0, 511).copy(tar, 513);
    expect(await codeOf(readApkIndexArchive(gzipSync(tar), options))).toBe('FORMAT_INVALID');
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
