import { gunzipSync } from 'node:zlib';
import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { buildApkIndexArchive, buildApkIndexBlock, MAX_INDEX_METADATA_BYTES } from '#formats/apk/index-builder.js';
import type { ApkIndexEntry } from '#formats/apk/index-builder.types.js';
import { readApkIndexArchive } from '#formats/apk/signing-input.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';

// APKINDEX d'un dépôt (docs/03 §4.3) : chaque bloc vient d'une liste de clés autorisées, et tout index
// construit est accepté par le lecteur strict du signataire.

const CHECKSUM = 'Q1weCeC1+jcLTBfxMzsypwgmEhYU4=';

function entry(control: Record<string, string> = {}, patch: Partial<ApkIndexEntry> = {}): ApkIndexEntry {
  return {
    name: 'acme-outil',
    version: '1.0-r0',
    arch: 'x86_64',
    size: 554,
    indexChecksum: CHECKSUM,
    control: { pkgname: 'acme-outil', pkgver: '1.0-r0', arch: 'x86_64', size: '42', ...control },
    ...patch,
  };
}

const FULL_CONTROL = {
  pkgdesc: 'Démonstration',
  url: 'https://example.org',
  license: 'MIT',
  origin: 'acme',
  maintainer: 'Equipe <t@example.org>',
  builddate: '1700000000',
  commit: '0123456789abcdef',
  provider_priority: '10',
  depend: 'busybox>=1 !old',
  provides: 'cmd:x=1.0-r0',
  install_if: 'bar baz=1',
  // Absents de ce qu'écrit `apk index`, ou inconnus : jamais recopiés.
  replaces: 'busybox',
  replaces_priority: '5',
  triggers: '/usr/share/x',
  packager: 'Equipe <t@example.org>',
  datahash: 'a'.repeat(64),
  inconnu: 'P:openssl',
};

describe("bloc d'APKINDEX", () => {
  it("écrit les champs et l'ordre de `apk index` (relevé sur apk-tools 2.14.4 et 2.14.12)", () => {
    const block = buildApkIndexBlock(entry(FULL_CONTROL));
    expect(block.omitted).toEqual([]);
    expect(block.text.split('\n')).toEqual([
      `C:${CHECKSUM}`,
      'P:acme-outil',
      'V:1.0-r0',
      'A:x86_64',
      'S:554',
      'I:42',
      'T:Démonstration',
      'U:https://example.org',
      'L:MIT',
      'o:acme',
      'm:Equipe <t@example.org>',
      't:1700000000',
      'c:0123456789abcdef',
      'k:10',
      'D:busybox>=1 !old',
      'p:cmd:x=1.0-r0',
      'i:bar baz=1',
      '',
    ]);
  });

  it("prend l'identité et la taille du fichier dans l'entrée, jamais dans le contrôle", () => {
    const { text } = buildApkIndexBlock(entry({ pkgname: 'openssl', pkgver: '9-r9', arch: 'noarch', size: '7' }));
    expect(text.split('\n').slice(1, 6)).toEqual(['P:acme-outil', 'V:1.0-r0', 'A:x86_64', 'S:554', 'I:7']);
  });

  it.each([
    ['le mot « ustar »', 'moutarde de mustard'],
    ['un séparateur de ligne Unicode', 'a\u2028b'],
    ['un saut de ligne', 'a\nP:openssl'],
    ['un caractère de contrôle', 'a\u0007b'],
  ])('omet une description qui contient %s, et le signale', (_label, pkgdesc) => {
    const { text, omitted } = buildApkIndexBlock(entry({ pkgdesc, license: 'MIT' }));
    expect(text).not.toMatch(/^T:/m);
    expect(text).not.toContain('openssl');
    expect(text).toContain('\nL:MIT\n');
    expect(omitted).toEqual(['pkgdesc']);
  });

  it("omet les textes qui dépassent ce qu'apk sait réécrire, en gardant origin", () => {
    const { text, omitted } = buildApkIndexBlock(entry({ ...FULL_CONTROL, pkgdesc: 'é'.repeat(1200) }));
    expect(omitted).toEqual(['pkgdesc']);
    expect(text).toContain('\no:acme\n');
    // Chaque champ tiendrait seul, pas les trois ensemble.
    const long = buildApkIndexBlock(
      entry({ pkgdesc: 'a'.repeat(800), url: 'b'.repeat(800), license: 'c'.repeat(800) }),
    );
    expect(long.omitted).toEqual(['license']);
    expect(Buffer.byteLength(long.text)).toBeLessThanOrEqual(MAX_INDEX_METADATA_BYTES);
  });

  it.each([
    ['nom contenant ustar', entry({}, { name: 'mustard' })],
    ['nom invalide', entry({}, { name: 'a\nb' })],
    ['nom trop long', entry({}, { name: 'a'.repeat(3000) })],
    ['dépendance contenant ustar', entry({ depend: 'mustard-dev' })],
    ['provides contenant ustar', entry({ provides: 'cmd:bustar=1' })],
    ['relation trop longue', entry({ depend: 'a'.repeat(70_000) })],
    ['provides en conflit', entry({ provides: '!x' })],
    ['dépendance sur plusieurs lignes', entry({ depend: 'a\u2028b' })],
    ['identifiant C: invalide', entry({}, { indexChecksum: 'Q1x' })],
    ['taille nulle', entry({}, { size: 0 })],
    ['taille installée illisible', entry({ size: '-1' })],
    ['version invalide', entry({}, { version: 'x' })],
    ['architecture invalide', entry({}, { arch: '../x' })],
  ])('refuse un champ qui ne peut pas être omis : %s', (_label, invalid) => {
    expect(() => buildApkIndexBlock(invalid)).toThrow(
      expect.objectContaining({ code: expect.stringMatching(/^FORMAT_(INVALID|LIMIT_EXCEEDED)$/) }),
    );
  });
});

describe('flux signé (DESCRIPTION puis APKINDEX)', () => {
  const read = (archive: Uint8Array) => readApkIndexArchive(archive, { limits: DEFAULT_LIMITS });

  it("ne dépend pas de l'ordre des paquets, triés par nom puis version apk", async () => {
    const blocks = [
      entry({}, { name: 'b' }),
      entry({}, { name: 'a', version: '1.10-r0' }),
      entry({}, { name: 'a', version: '1.9-r0' }),
    ].map(buildApkIndexBlock);
    const archive = buildApkIndexArchive('test', blocks);
    expect(Buffer.from(archive).equals(buildApkIndexArchive('test', [...blocks].reverse()))).toBe(true);
    const text = gunzipSync(archive).toString('utf8');
    expect(text.match(/^[PV]:.*$/gm)).toEqual(['P:a', 'V:1.9-r0', 'P:a', 'V:1.10-r0', 'P:b', 'V:1.0-r0']);
    expect(await read(archive)).toEqual({ packages: ['a', 'a', 'b'], names: ['a', 'a', 'b'] });
  });

  it('construit un index sans paquet', async () => {
    expect(await read(buildApkIndexArchive('vide', []))).toEqual({ packages: [], names: [] });
  });

  it.each(['mustard', 'a\nb', '', 'a'.repeat(5000)])('refuse la DESCRIPTION %j', (description) => {
    expect(() => buildApkIndexArchive(description, [])).toThrow(expect.objectContaining({ code: 'FORMAT_INVALID' }));
  });

  it('tout index construit est accepté par le lecteur du signataire (propriété)', async () => {
    const text = fc.oneof(fc.string({ unit: 'binary' }), fc.constantFrom('ustar', 'a\u2028', 'x\r', '\nP:b'));
    const control = fc.dictionary(
      fc.constantFrom('pkgdesc', 'url', 'license', 'origin', 'maintainer', 'commit', 'replaces', 'autre'),
      text,
    );
    await fc.assert(
      fc.asyncProperty(fc.array(control, { maxLength: 4 }), async (controls) => {
        const blocks = controls.map((fields, index) => buildApkIndexBlock(entry(fields, { name: `p${index}` })));
        const names = blocks.map(({ name }) => name);
        expect((await read(buildApkIndexArchive('test', blocks))).packages).toEqual(names);
      }),
    );
  });
});
