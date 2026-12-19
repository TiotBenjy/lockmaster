import { gzipSync } from 'node:zlib';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { readApkIndexArchive } from '../../../../src/formats/apk/signing-input.js';
import { FormatError } from '../../../../src/formats/common/errors.js';
import { DEFAULT_LIMITS } from '../../../../src/formats/common/limits.js';
import { writeCanonicalTar } from '../../../../src/formats/common/tar-canonical.js';
import { buildTar } from '../../../fixtures/builders/tar.js';

// Contenu présenté au signataire pour une signature RSA APK (ADR-0009, docs/03 §4.3) : le flux gzip n°2
// d'APKINDEX.tar.gz (apk-index ; les paquets APK ne sont pas signés, ADR-0017). Le lecteur exige un seul
// membre gzip couvrant tout le contenu, un tar canonique et une structure exacte.
// apk-tools lit tous les membres comme un seul flux tar : rien dans le membre signé ne doit pouvoir être
// relu comme un autre en-tête après un décalage introduit par le membre de signature.

const options = { limits: DEFAULT_LIMITS };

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
    // Sens inverse (ADR-0017, décision 5) : aucune clé de .PKGINFO lisible dans un index signé.
    [
      'DESCRIPTION sur plusieurs lignes',
      indexArchive([
        { path: 'DESCRIPTION', data: `alpine-3\ndatahash = ${'d'.repeat(64)}\npkgname = openssl\n` },
        apkindex(`${BLOCK_HELLO}\n`),
      ]),
    ],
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
        await readApkIndexArchive(gzipSync(bytes), options).catch((error: unknown) =>
          expect(error).toBeInstanceOf(FormatError),
        );
      }),
    );
  });
});
