import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { apkFormat } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { debFormat } from '#formats/deb/format.js';
import type { PackageFormat } from '#formats/package-format.js';
import { buildApk } from '#test/fixtures/builders/apk.js';
import { compress, EXTENSIONS, type FixtureCompression, legacyZstdFrame } from '#test/fixtures/builders/compress.js';
import { buildDeb, controlText, DEFAULT_CONTROL } from '#test/fixtures/builders/deb.js';
import { buildTar } from '#test/fixtures/builders/tar.js';

// Octets stockés après la fin d'un flux compressé (SEC-01) : sans contrôle, zlib et zstd s'arrêtent en silence,
// l'antivirus ne voit pas la suite, et un client à un autre décodeur pourrait l'installer. Chaque paquet est donc
// refusé, ou rendu en entier à l'antivirus.

const options = { limits: DEFAULT_LIMITS };
const NUL = Buffer.alloc(1);

/** Parcours d'une réception : lecture du paquet, puis de chaque flux interne. Rend l'erreur ou les flux lus. */
async function receive(format: PackageFormat, bytes: Uint8Array): Promise<string> {
  const source = new BufferSource(bytes);
  let seen = '';
  try {
    await format.parse(source, options);
    for await (const stream of format.innerStreams(source, options)) {
      for await (const chunk of stream.data) seen += Buffer.from(chunk).toString('latin1');
    }
    return seen;
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

const dataTar = (endMarker = true) => buildTar([{ path: './opt/sain', data: 'SAIN' }], { endMarker });
const hiddenTar = buildTar([{ path: './opt/cache', data: 'CACHE' }]);
const controlTar = buildTar([{ path: './control', data: controlText(DEFAULT_CONTROL) }]);
const hiddenControlTar = buildTar([{ path: './postinst', data: '#!/bin/sh\n', mode: 0o755 }]);

/** Paquet dont un membre est remplacé par `stored`, octet pour octet. */
function debWith(part: 'control' | 'data', compression: FixtureCompression, stored: readonly Uint8Array[]): Uint8Array {
  const member = { name: `${part}.tar${EXTENSIONS[compression]}`, data: Buffer.concat(stored) };
  return buildDeb({
    members: ({ binary, control, data }) => (part === 'control' ? [binary, member, data] : [binary, control, member]),
  });
}

/** Suites jamais décodées avec le premier flux : elles doivent être refusées. */
const SILENT_TAILS: readonly [string, FixtureCompression, (hidden: Uint8Array) => Uint8Array][] = [
  ['gzip, un octet nul', 'gzip', () => NUL],
  ['gzip, un octet nul puis un gzip', 'gzip', (hidden) => Buffer.concat([NUL, gzipSync(hidden)])],
  ['gzip, 200 000 octets nuls', 'gzip', () => Buffer.alloc(200_000)],
  ['gzip, début de magie', 'gzip', () => Uint8Array.of(0x1f)],
  ['zstd, un octet nul', 'zstd', () => NUL],
  ['zstd, trame v0.7', 'zstd', legacyZstdFrame],
  ['zstd, 200 000 octets quelconques', 'zstd', () => Buffer.alloc(200_000, 1)],
  ['xz, un octet nul', 'xz', () => NUL],
  ['xz, texte', 'xz', () => Buffer.from('suite')],
  ['bzip2, un octet nul', 'bzip2', () => NUL],
  ['bzip2, texte', 'bzip2', () => Buffer.from('suite')],
];

/** Trame zstd « à sauter » (RFC 8878 §3.1.2) : magie, taille sur 4 octets, contenu libre ignoré des décodeurs. */
function skippableFrame(content: Uint8Array): Uint8Array {
  const header = Buffer.alloc(8);
  header.writeUInt32LE(0x184d2a50, 0);
  header.writeUInt32LE(content.length, 4);
  return Buffer.concat([header, content]);
}

/** Suites que le décodeur compte comme lues (docs/03 §2.1) : admises, aucun client n'en installe rien. */
const HARMLESS_TAILS: readonly [string, FixtureCompression, Uint8Array][] = [
  ['zstd, 1 octet de magie', 'zstd', Uint8Array.of(0x28)],
  ['zstd, 3 octets de magie', 'zstd', Uint8Array.of(0x28, 0xb5, 0x2f)],
  ['zstd, trame à sauter', 'zstd', skippableFrame(hiddenTar)],
  ['xz, remplissage nul de 4 octets', 'xz', Buffer.alloc(4)],
];

describe('deb : suites admises sans effet', () => {
  it.each(HARMLESS_TAILS)('%s : seul le contenu du premier flux est rendu', async (_label, compression, tail) => {
    const seen = await receive(debFormat, debWith('data', compression, [compress(dataTar(), compression), tail]));
    expect(seen).toContain('SAIN');
    expect(seen).not.toContain('CACHE');
  });
});

describe('deb : octets après la fin d un flux compressé', () => {
  it.each(SILENT_TAILS)('data.tar refusé : %s', async (_label, compression, tail) => {
    const deb = debWith('data', compression, [compress(dataTar(), compression), tail(hiddenTar)]);
    expect(await receive(debFormat, deb)).toBe('FORMAT_CORRUPT_STREAM');
  });

  // bzip2 n'est pas admis pour control.tar.
  const controlTails = SILENT_TAILS.filter(([, compression]) => compression !== 'bzip2');
  it.each(controlTails)('control.tar refusé dès la lecture : %s', async (_label, compression, tail) => {
    const deb = debWith('control', compression, [compress(controlTar, compression), tail(hiddenControlTar)]);
    await expect(debFormat.parse(new BufferSource(deb), options)).rejects.toMatchObject({
      code: 'FORMAT_CORRUPT_STREAM',
    });
  });

  it.each(controlTails)('control.tar refusé aussi dans le flux de l antivirus : %s', async (_label, kind, tail) => {
    const deb = debWith('control', kind, [compress(controlTar, kind), tail(hiddenControlTar)]);
    const read = async () => {
      for await (const stream of debFormat.innerStreams(new BufferSource(deb), options)) {
        for await (const _chunk of stream.data) {
          // consommation complète
        }
      }
    };
    await expect(read()).rejects.toMatchObject({ code: 'FORMAT_CORRUPT_STREAM' });
  });

  // dpkg d'Ubuntu 22.04 lit la trame v0.7 et installerait le fichier caché.
  it('archive sans fin suivie d une trame zstd v0.7 : refusée pour ses octets en trop', async () => {
    const deb = debWith('data', 'zstd', [compress(dataTar(false), 'zstd'), legacyZstdFrame(hiddenTar)]);
    expect(await receive(debFormat, deb)).toBe('FORMAT_CORRUPT_STREAM');
  });

  it.each(['none', 'gzip', 'zstd', 'xz', 'bzip2'] as const)(
    'second flux %s, décodé avec le premier : refusé après une fin d archive, vu en entier sinon',
    async (kind) => {
      const hidden = compress(hiddenTar, kind);
      const ended = debWith('data', kind, [compress(dataTar(), kind), hidden]);
      expect(await receive(debFormat, ended)).toBe('FORMAT_INVALID');
      const open = await receive(debFormat, debWith('data', kind, [compress(dataTar(false), kind), hidden]));
      expect(open).toContain('SAIN');
      expect(open).toContain('CACHE');
    },
  );

  it('sans compression : des données après la fin d archive sont refusées', async () => {
    const deb = debWith('data', 'none', [dataTar(), Buffer.from('suite')]);
    expect(await receive(debFormat, deb)).toBe('FORMAT_INVALID');
  });

  it.each(['none', 'gzip', 'zstd', 'xz', 'bzip2'] as const)(
    'accepte le remplissage nul de tar dans le flux et l octet d alignement d ar (%s)',
    async (kind) => {
      for (const padding of [0, 512, 8192, 8193]) {
        const stored = compress(Buffer.concat([dataTar(), Buffer.alloc(padding)]), kind);
        expect(await receive(debFormat, debWith('data', kind, [stored]))).toContain('SAIN');
      }
      if (kind === 'bzip2') return;
      const stored = compress(Buffer.concat([controlTar, Buffer.alloc(8192)]), kind);
      expect(await receive(debFormat, debWith('control', kind, [stored]))).toContain('echo bonjour');
    },
  );
});

describe('apk : octets après la fin d un membre gzip', () => {
  const sane = (endMarker: boolean) => gzipSync(buildTar([{ path: 'opt/sain', data: 'SAIN' }], { endMarker }));
  const hidden = gzipSync(buildTar([{ path: 'opt/cache', data: 'CACHE' }]));

  /** Paquet au datahash juste : seul le contrôle des octets en trop peut le refuser. */
  function apkWithData(parts: readonly Uint8Array[]): Uint8Array {
    const data = Buffer.concat(parts);
    const datahash = createHash('sha256').update(data).digest('hex');
    return buildApk({ datahash, members: ({ control }) => [control, data] });
  }

  // apk 3.20 et 3.22 répond « IO ERROR » aux octets nuls suivis d'un second membre.
  it.each<[string, readonly Uint8Array[]]>([
    ['un octet nul', [NUL]],
    ['un octet nul puis un membre', [NUL, hidden]],
    ['512 octets nuls puis un membre', [Buffer.alloc(512), hidden]],
    ['200 000 octets nuls', [Buffer.alloc(200_000)]],
    ['un début de magie', [Uint8Array.of(0x1f)]],
    ['du texte', [Buffer.from('suite')]],
  ])('données refusées : %s, avec ou sans fin d archive', async (_label, tail) => {
    for (const endMarker of [true, false]) {
      expect(await receive(apkFormat, apkWithData([sane(endMarker), ...tail]))).toBe('FORMAT_CORRUPT_STREAM');
    }
  });

  it('un second membre accolé est vu par l antivirus, ou refusé après une fin d archive', async () => {
    expect(await receive(apkFormat, apkWithData([sane(false), hidden]))).toContain('CACHE');
    expect(await receive(apkFormat, apkWithData([sane(true), hidden]))).toBe('FORMAT_INVALID');
  });

  it('refuse des octets entre la signature, le contrôle et les données', async () => {
    const signature = [{ path: '.SIGN.RSA256.equipe.rsa.pub', data: 'x' }];
    const afterSignature = buildApk({
      signature,
      members: ({ signature: signed = NUL, control, data }) => [signed, NUL, control, data],
    });
    expect(await receive(apkFormat, afterSignature)).toBe('FORMAT_INVALID');
    expect(await receive(apkFormat, apkWithData([NUL, sane(true)]))).toBe('FORMAT_CORRUPT_STREAM');
  });

  it('accepte le remplissage nul de tar dans le membre de données', async () => {
    const padded = gzipSync(Buffer.concat([buildTar([{ path: 'opt/sain', data: 'SAIN' }]), Buffer.alloc(8192)]));
    expect(await receive(apkFormat, apkWithData([padded]))).toContain('SAIN');
  });
});
