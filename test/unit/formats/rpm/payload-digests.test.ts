import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { rpmFormat } from '#formats/rpm/format.js';
import { buildRpm, type RpmSpec, type RpmTag, rpmPayload, TYPE } from '#test/fixtures/builders/rpm.js';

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
