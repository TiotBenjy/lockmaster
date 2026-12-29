import { describe, expect, it } from 'vitest';
import type { ContentInventory } from '#domain/content-inventory.js';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { debFormat } from '#formats/deb/format.js';
import type { PackageFormat } from '#formats/package-format.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { buildDeb } from '#test/fixtures/builders/deb.js';
import { buildRpm, type RpmTag, TYPE } from '#test/fixtures/builders/rpm.js';
import { paxRecords, type TarSpec } from '#test/fixtures/builders/tar.js';

// Inventaire des fichiers installés relevé pendant la lecture des flux internes (docs/03 §2.1, règle
// `sensitive-content`, SEC-02) : deb et apk par leur archive de données, rpm par son en-tête.

const options = { limits: DEFAULT_LIMITS };

async function inventoryOf(format: PackageFormat, bytes: Uint8Array): Promise<ContentInventory | undefined> {
  let inventory: ContentInventory | undefined;
  for await (const stream of format.innerStreams(new BufferSource(bytes), options)) {
    for await (const _chunk of stream.data) {
      // Lecture complète du flux, comme l'antivirus.
    }
    if (stream.inventory !== undefined) inventory = stream.inventory();
  }
  return inventory;
}

async function codeOf(format: PackageFormat, bytes: Uint8Array): Promise<string> {
  try {
    await inventoryOf(format, bytes);
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${String(error)}`;
  }
}

const capability = (path: string, prefix = 'SCHILY'): TarSpec[] => [
  { path: 'PaxHeaders/cap', type: 'x', data: paxRecords({ [`${prefix}.xattr.security.capability`]: 'v' }) },
  { path, data: 'binaire', mode: 0o755 },
];

describe('inventaire deb (data.tar)', () => {
  it('relève capacités, chemins sensibles, périphériques et dossiers inscriptibles par tous', async () => {
    const deb = buildDeb({
      dataFiles: [
        ...capability('./usr/bin/ping'),
        { path: './etc/cron.d/', type: '5', mode: 0o755 },
        { path: './etc/cron.d/tache', data: '* * * * * root id\n' },
        { path: './dev/piege', type: '3', mode: 0o666 },
        { path: './var/partage/', type: '5', mode: 0o777 },
        { path: './tmp/', type: '5', mode: 0o1777 },
      ],
    });
    expect(await inventoryOf(debFormat, deb)).toMatchObject({
      capabilities: ['/usr/bin/ping'],
      sensitivePaths: ['/etc/cron.d/tache'],
      devices: ['/dev/piege'],
      worldWritable: ['/var/partage'],
    });
  });

  it('relève un lien symbolique vers un chemin sensible', async () => {
    const deb = buildDeb({ dataFiles: [{ path: './usr/lib/x/sudo', type: '2', linkTarget: '/etc/sudoers.d' }] });
    expect((await inventoryOf(debFormat, deb))?.sensitivePaths).toEqual(['/usr/lib/x/sudo']);
  });

  it('refuse l inventaire tant que data.tar n est pas lu en entier', async () => {
    const streams = debFormat.innerStreams(new BufferSource(buildDeb()), options);
    for await (const stream of streams) {
      if (stream.name === 'data.tar') expect(() => stream.inventory?.()).toThrow(/avant la fin/);
      for await (const _chunk of stream.data) {
        // Lecture complète.
      }
    }
  });

  it.each([
    ['un chemin qui remonte', [{ path: './usr/../../etc/shadow', data: 'x' }]],
    ['un type sparse', [{ path: './usr/bin/x', type: 'S' }]],
    ['une clé pax inconnue', [{ path: 'P', type: 'x', data: paxRecords({ 'GNU.sparse.map': '0' }) }, { path: './a' }]],
  ] as const)('arrête le flux sur %s', async (_label, dataFiles) => {
    expect(await codeOf(debFormat, buildDeb({ dataFiles: dataFiles as readonly TarSpec[] }))).toBe('FORMAT_INVALID');
  });
});

describe('inventaire apk (membre de données)', () => {
  it('admet l empreinte d abuild-tar et relève les capacités de bsdtar', async () => {
    const apk = buildApk({
      dataFiles: [
        { path: 'PaxHeaders/a', type: 'x', data: paxRecords({ 'APK-TOOLS.checksum.SHA1': 'abc' }) },
        { path: 'usr/bin/hello', data: 'binaire', mode: 0o755 },
        ...capability('usr/bin/ping', 'LIBARCHIVE'),
      ],
    });
    expect(await inventoryOf(apkFormat, apk)).toMatchObject({ capabilities: ['/usr/bin/ping'], entries: 2 });
  });

  it('relève un fichier setgid sous /etc/apk', async () => {
    const apk = buildApk({ dataFiles: [{ path: 'etc/apk/repositories', data: 'x', mode: 0o2644 }] });
    expect(await inventoryOf(apkFormat, apk)).toMatchObject({
      setgid: ['/etc/apk/repositories'],
      sensitivePaths: ['/etc/apk/repositories'],
    });
  });
});

describe('inventaire rpm (en-tête)', () => {
  const FILES = [
    { name: './usr/bin/ping', data: 'binaire', mode: 0o100755 },
    { name: './etc/sudoers.d/regle', data: 'ALL ALL=(ALL) NOPASSWD: ALL\n', mode: 0o100440 },
    { name: './usr/lib/lien', data: '', mode: 0o120777 },
  ];
  const tags = (extra: readonly RpmTag[] = []): RpmTag[] => [
    { tag: 1036, type: TYPE.STRING_ARRAY, value: ['', '', '/etc/cron.d'] },
    { tag: 5010, type: TYPE.STRING_ARRAY, value: ['cap_net_raw=ep', '', ''] },
    ...extra,
  ];

  it('relève capacités (FILECAPS), chemins sensibles et liens (FILELINKTOS)', async () => {
    expect(await inventoryOf(rpmFormat, buildRpm({ files: FILES, tags: tags() }))).toMatchObject({
      capabilities: ['/usr/bin/ping'],
      sensitivePaths: ['/etc/sudoers.d/regle', '/usr/lib/lien'],
      entries: 3,
    });
  });

  it.each([
    ['FILEMODES', { tag: 1030, type: TYPE.INT16, value: [0o100755, 0o100440] }],
    ['FILECAPS', { tag: 5010, type: TYPE.STRING_ARRAY, value: ['cap_net_raw=ep'] }],
    ['FILELINKTOS', { tag: 1036, type: TYPE.STRING_ARRAY, value: ['', '/etc/cron.d'] }],
  ])('refuse un %s qui ne compte pas un élément par fichier', async (_label, tag) => {
    expect(await codeOf(rpmFormat, buildRpm({ files: FILES, tags: tags([tag]) }))).toBe('FORMAT_INVALID');
  });

  it('refuse des fichiers sans FILEMODES, un lien sans cible et un type de fichier inconnu', async () => {
    expect(await codeOf(rpmFormat, buildRpm({ files: FILES, tags: tags(), omit: [1030] }))).toBe('FORMAT_INVALID');
    const noTarget = tags([{ tag: 1036, type: TYPE.STRING_ARRAY, value: ['', '', ''] }]);
    expect(await codeOf(rpmFormat, buildRpm({ files: FILES, tags: noTarget }))).toBe('FORMAT_INVALID');
    const socket = [{ name: './run/x.sock', data: '', mode: 0o140755 }];
    expect(await codeOf(rpmFormat, buildRpm({ files: socket }))).toBe('FORMAT_INVALID');
  });
});
