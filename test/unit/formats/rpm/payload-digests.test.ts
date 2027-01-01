import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { checkedPayload } from '#formats/rpm/payload-digests.js';
import { compress } from '#test/fixtures/builders/compress.js';
import { buildCpio, buildRpm, type RpmSpec, type RpmTag, rpmPayload, TYPE } from '#test/fixtures/builders/rpm.js';

// Empreintes du payload dans l'en-tête. rpm 4.16, 4.19 et 6.0 acceptent un paquet dont PAYLOADDIGEST est
// faux si PAYLOADDIGESTALT est l'empreinte du fichier stocké : un en-tête signé vaudrait alors pour deux
// payloads. Chaque empreinte présente est donc vérifiée, compressée ou non.

const options = { limits: DEFAULT_LIMITS };
const digest = (algorithm: string, data: Uint8Array) => createHash(algorithm).update(data).digest('hex');
const array = (tag: number, ...value: string[]): RpmTag => ({ tag, type: TYPE.STRING_ARRAY, value });
const text = (tag: number, value: string): RpmTag => ({ tag, type: TYPE.STRING, value });

/** Lecture complète, comme à la réception : métadonnées puis tous les flux internes. */
async function receive(spec: RpmSpec): Promise<string> {
  const source = new BufferSource(buildRpm(spec));
  try {
    await rpmFormat.parse(source, options);
    for await (const stream of rpmFormat.innerStreams(source, options)) {
      for await (const _chunk of stream.data) {
        // consommation complète
      }
    }
    return 'accepté';
  } catch (error) {
    return (error as { code?: string }).code ?? String(error);
  }
}

const { plain, stored } = rpmPayload();
const other = Buffer.from('un autre payload');

describe('empreintes du payload RPM', () => {
  it.each(['gzip', 'xz', 'zstd', 'bzip2', 'none'] as const)(
    'accepte les six empreintes justes (%s)',
    async (compression) => {
      const payload = rpmPayload({ compression });
      const tags = [
        array(5097, digest('sha256', payload.plain)),
        text(5121, digest('sha512', payload.stored)),
        text(5122, digest('sha512', payload.plain)),
        text(5123, digest('sha3-256', payload.stored)),
        text(5124, digest('sha3-256', payload.plain)),
      ];
      expect(await receive({ compression, tags })).toBe('accepté');
    },
  );

  it.each<[string, RpmTag]>([
    ['PAYLOADDIGESTALT d un autre payload', array(5097, digest('sha256', other))],
    ['PAYLOADDIGESTALT du payload compressé', array(5097, digest('sha256', stored))],
    ['PAYLOADDIGESTALT à deux valeurs, dont la juste', array(5097, digest('sha256', plain), digest('sha256', other))],
    ['PAYLOADDIGESTALT mal formé', array(5097, 'abc')],
    ['PAYLOADSHA512 faux', text(5121, digest('sha512', other))],
    ['PAYLOADSHA512ALT faux', text(5122, digest('sha512', other))],
    ['PAYLOADSHA3_256 faux', text(5123, digest('sha3-256', other))],
    ['PAYLOADSHA3_256ALT faux', text(5124, digest('sha3-256', other))],
    ['PAYLOADSHA512 du mauvais type', array(5121, digest('sha512', stored))],
  ])('refuse %s', async (_label, tag) => {
    expect(await receive({ tags: [tag] })).toBe('FORMAT_INVALID');
  });

  it('refuse PAYLOADDIGESTALT sans algorithme déclaré', async () => {
    expect(await receive({ omit: [5092, 5093], tags: [array(5097, digest('sha256', plain))] })).toBe('FORMAT_INVALID');
  });
});

// PAYLOADDIGESTALT est comparé au payload décompressé ici, au payload stocké par rpm : si le payload décompressé
// était lui-même compressé, il serait un second payload valable pour le même en-tête signé.
describe('payload RPM décompressé : une archive cpio', () => {
  it.each(['gzip', 'zstd'] as const)(
    'refuse un payload compressé deux fois (%s), empreintes justes',
    async (compression) => {
      const payload = compress(plain, compression);
      const tags = [array(5097, digest('sha256', payload))];
      expect(await receive({ compression, payload, tags })).toBe('FORMAT_INVALID');
    },
  );

  it.each<[string, Uint8Array]>([
    ['vide', new Uint8Array(0)],
    ['plus court que la magie', Buffer.from('07070')],
    ['d une magie cpio que rpm ne lit pas (odc)', Buffer.from('070707'.padEnd(200, '0'))],
    ['qui ne commence pas par la magie', Buffer.concat([Buffer.from(' '), plain])],
  ])('refuse un payload %s', async (_label, payload) => {
    expect(await receive({ payload })).toBe('FORMAT_INVALID');
    // Sans compression, un payload vide est un fichier qui s'arrête après l'en-tête : refusé dès sa lecture.
    const uncompressed = payload.length === 0 ? 'FORMAT_TRUNCATED' : 'FORMAT_INVALID';
    expect(await receive({ payload, compression: 'none' })).toBe(uncompressed);
  });

  it.each(['070701', '070702', '07070X'])('accepte la magie %s', async (magic) => {
    const payload = Buffer.concat([Buffer.from(magic), plain.subarray(6)]);
    expect(await receive({ payload })).toBe('accepté');
  });

  it('accepte un paquet sans fichier : son archive ne contient que la fin', async () => {
    expect(await receive({ payload: buildCpio([]) })).toBe('accepté');
    expect(await receive({ payload: buildCpio([]), compression: 'none' })).toBe('accepté');
  });

  it('reconnaît la magie reçue en plusieurs morceaux, sans rien perdre ni rendre avant de l avoir lue', async () => {
    async function* pieces(data: Uint8Array): AsyncGenerator<Uint8Array> {
      yield new Uint8Array(0);
      for (const [start, end] of [
        [0, 1],
        [1, 5],
        [5, 9],
        [9, data.length],
      ])
        yield data.subarray(start, end);
    }
    const read = async (data: Uint8Array): Promise<Buffer[]> => {
      const chunks: Buffer[] = [];
      try {
        for await (const chunk of checkedPayload(pieces(data), {})) chunks.push(Buffer.from(chunk));
      } catch (error) {
        expect(error).toMatchObject({ code: 'FORMAT_INVALID' });
        expect(chunks).toEqual([]);
        throw error;
      }
      return chunks;
    };
    expect(Buffer.concat(await read(plain)).equals(plain)).toBe(true);
    await expect(read(compress(plain, 'zstd'))).rejects.toThrow('cpio');
  });
});
