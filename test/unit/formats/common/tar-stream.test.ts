import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { ResolvedTarHeader } from '#formats/common/tar-header.types.js';
import { scanTarStream } from '#formats/common/tar-stream.js';
import type { TarStreamOptions } from '#formats/common/tar-stream.types.js';
import { buildTar, paxRecords, type TarSpec, tarEntry } from '#test/fixtures/builders/tar.js';

// Lecture en flux des en-têtes d'une archive de fichiers installés (docs/03 §2.1, SEC-01, SEC-02) : les
// octets passent intacts, les entrées sont relevées quel que soit le découpage, et toute anomalie de
// structure interrompt le flux.

const LONG = `./usr/share/${'tres-long-'.repeat(15)}fichier`;

async function* chunked(bytes: Uint8Array, sizes: readonly number[] = [bytes.length]): AsyncGenerator<Uint8Array> {
  let offset = 0;
  let index = 0;
  while (offset < bytes.length) {
    const size = Math.max(1, sizes[index % sizes.length] ?? bytes.length);
    yield bytes.subarray(offset, offset + size);
    offset += size;
    index += 1;
  }
}

async function scan(
  bytes: Uint8Array,
  patch: Partial<TarStreamOptions> = {},
  sizes?: readonly number[],
): Promise<{ entries: ResolvedTarHeader[]; output: Uint8Array }> {
  const entries: ResolvedTarHeader[] = [];
  const parts: Uint8Array[] = [];
  const options: TarStreamOptions = {
    maxEntries: 100,
    maxExtendedHeaderBytes: 4096,
    pax: 'installed',
    requireEndMarker: true,
    onEntry: (entry) => entries.push(entry),
    ...patch,
  };
  for await (const part of scanTarStream(chunked(bytes, sizes), options)) parts.push(part);
  return { entries, output: Buffer.concat(parts) };
}

async function codeOf(bytes: Uint8Array, patch: Partial<TarStreamOptions> = {}): Promise<string> {
  try {
    await scan(bytes, patch);
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? 'erreur sans code';
  }
}

const SAMPLE: TarSpec[] = [
  { path: './', type: '5', mode: 0o755 },
  { path: './usr/bin/su', data: 'binaire', mode: 0o4755 },
  { path: './usr/lib/libx.so', type: '2', mode: 0o777, linkTarget: 'libx.so.1' },
  { path: '././@LongLink', type: 'L', data: `${LONG}\0`, format: 'gnu' },
  { path: LONG.slice(0, 100), data: 'x'.repeat(1500), format: 'gnu' },
  { path: 'PaxHeaders/ping', type: 'x', data: paxRecords({ 'SCHILY.xattr.security.capability': 'v' }) },
  { path: './usr/bin/ping', data: 'ping', mode: 0o755 },
];

describe('scanTarStream', () => {
  it('laisse passer les octets intacts et relève chaque entrée', async () => {
    const archive = buildTar(SAMPLE);
    const { entries, output } = await scan(archive);
    expect(Buffer.from(output).equals(Buffer.from(archive))).toBe(true);
    expect(entries.map((entry) => [entry.path, entry.type, entry.mode])).toEqual([
      ['./', 'directory', 0o755],
      ['./usr/bin/su', 'file', 0o4755],
      ['./usr/lib/libx.so', 'symlink', 0o777],
      [LONG, 'file', 0o644],
      ['./usr/bin/ping', 'file', 0o755],
    ]);
    expect(entries[2]?.linkTarget).toBe('libx.so.1');
    expect(entries[4]?.xattrs).toEqual(['security.capability']);
  });

  it('relève les mêmes entrées quel que soit le découpage du flux', async () => {
    const archive = buildTar(SAMPLE);
    const reference = (await scan(archive)).entries;
    await fc.assert(
      fc.asyncProperty(fc.array(fc.integer({ min: 1, max: 700 }), { minLength: 1, maxLength: 20 }), async (sizes) => {
        expect((await scan(archive, {}, sizes)).entries).toEqual(reference);
      }),
      { numRuns: 200 },
    );
  });

  it('admet l empreinte d abuild-tar et les attributs étendus de bsdtar pour les fichiers installés', async () => {
    const archive = buildTar([
      {
        path: 'PaxHeaders/a',
        type: 'x',
        data: paxRecords({ 'APK-TOOLS.checksum.SHA1': 'abc', 'LIBARCHIVE.xattr.user.x': 'v' }),
      },
      { path: 'usr/bin/a', data: 'a' },
    ]);
    expect((await scan(archive)).entries[0]?.xattrs).toEqual(['user.x']);
  });

  it.each([
    [
      'clé pax inconnue',
      [
        { path: 'P', type: 'x', data: paxRecords({ 'GNU.sparse.name': 'x' }) },
        { path: 'a', data: 'a' },
      ],
    ],
    [
      'chemin pax différent du nom ustar',
      [{ path: 'P', type: 'x', data: paxRecords({ path: 'etc/cron.d/x' }) }, { path: 'a' }],
    ],
    ['somme de contrôle fausse', [{ path: 'a', data: 'a', corruptChecksum: true }]],
    ['en-tête étendu sans entrée', [{ path: 'P', type: 'x', data: paxRecords({ mtime: '1' }) }]],
    ['type inconnu', [{ path: 'a', type: 'Z' }]],
  ] as const)('refuse : %s', async (_label, specs) => {
    expect(await codeOf(buildTar(specs as readonly TarSpec[]))).toBe('FORMAT_INVALID');
  });

  it('refuse un nom qui commence par un octet nul, même avec un préfixe (bloc de fin pour apk)', async () => {
    const hidden = tarEntry({ path: 'usr/bin/su', data: 'binaire', mode: 0o4755 });
    expect(await codeOf(buildTar([{ path: '', prefix: 'usr/share/doc/x', data: hidden }]))).toBe('FORMAT_INVALID');
  });

  it('borne le nombre d en-têtes étendus, pax globaux compris', async () => {
    const global = { path: 'G', type: 'g', data: paxRecords({ comment: 'x' }) };
    const archive = buildTar([global, global, global, { path: 'a' }]);
    expect(await codeOf(archive, { maxEntries: 2 })).toBe('FORMAT_LIMIT_EXCEEDED');
  });

  it('refuse les attributs étendus dans une archive de contrôle', async () => {
    const archive = buildTar([
      { path: 'P', type: 'x', data: paxRecords({ 'SCHILY.xattr.security.capability': 'v' }) },
      { path: 'a', data: 'a' },
    ]);
    expect(await codeOf(archive, { pax: 'control' })).toBe('FORMAT_INVALID');
  });

  it('refuse des données après la fin de l archive', async () => {
    const archive = Buffer.concat([buildTar([{ path: 'a', data: 'a' }]), tarEntry({ path: 'cache', data: 'x' })]);
    expect(await codeOf(archive)).toBe('FORMAT_INVALID');
  });

  it('exige la fin d archive, sauf si elle est facultative et que le flux s arrête entre deux entrées', async () => {
    const archive = buildTar([{ path: 'a', data: 'a' }], { endMarker: false });
    expect(await codeOf(archive)).toBe('FORMAT_TRUNCATED');
    expect(await codeOf(archive, { requireEndMarker: false })).toBe('aucune erreur');
    expect(await codeOf(archive.subarray(0, 700), { requireEndMarker: false })).toBe('FORMAT_TRUNCATED');
    expect(await codeOf(buildTar([{ path: 'a' }]).subarray(0, 512 + 512 + 100))).toBe('FORMAT_TRUNCATED');
  });

  it('borne le nombre d entrées et la taille des en-têtes étendus', async () => {
    const many = buildTar([{ path: 'a' }, { path: 'b' }, { path: 'c' }]);
    expect(await codeOf(many, { maxEntries: 2 })).toBe('FORMAT_LIMIT_EXCEEDED');
    const big = buildTar([{ path: 'P', type: 'x', data: paxRecords({ comment: 'x'.repeat(5000) }) }, { path: 'a' }]);
    expect(await codeOf(big)).toBe('FORMAT_LIMIT_EXCEEDED');
  });
});
