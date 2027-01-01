import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource, type ByteSource } from '#formats/common/source.js';
import { readHeaderSignature } from '#formats/rpm/layout.js';
import { inspectRpm, replaceRpmSignature } from '#formats/rpm/resign.js';
import { buildRpm, TYPE } from '#test/fixtures/builders/rpm.js';

const options = { limits: DEFAULT_LIMITS };

/** Paquet de signature v4, binaire, RSA, SHA-512, de forme valide et sans valeur. */
function signaturePacket(): Buffer {
  const body = Buffer.from([4, 0, 1, 10, ...new Array<number>(300).fill(7)]);
  return Buffer.concat([Buffer.from([0x89, body.length >> 8, body.length & 0xff]), body]);
}

const read = (bytes: Uint8Array) => readHeaderSignature(new BufferSource(bytes), options);

describe("signature RSA de l'en-tête (RSAHEADER)", () => {
  it('est lue sans lire le reste du paquet', async () => {
    const original = buildRpm({ files: [{ name: './usr/bin/gros', data: 'x'.repeat(50_000) }] });
    const signature = signaturePacket();
    const { head, copyFrom } = replaceRpmSignature(await inspectRpm(new BufferSource(original), options), signature);
    const source = new BufferSource(Buffer.concat([head, original.subarray(copyFrom)]));
    let lastRead = 0;
    const watched: ByteSource = {
      size: source.size,
      stream: (...args) => source.stream(...args),
      read: (offset, length, signal) => {
        lastRead = Math.max(lastRead, offset + length);
        return source.read(offset, length, signal);
      },
    };
    expect(Buffer.from((await readHeaderSignature(watched, options)) ?? [])).toEqual(signature);
    expect(lastRead).toBeLessThanOrEqual(head.length);
  });

  it('est absente d un paquet non signé', async () => {
    expect(await read(buildRpm({}))).toBeUndefined();
  });

  it('refuse un tag d un autre type, un paquet tronqué ou un autre format', async () => {
    const wrongType = buildRpm({ signatureTags: [{ tag: 268, type: TYPE.STRING, value: 'x' }] });
    await expect(read(wrongType)).rejects.toMatchObject({ code: 'FORMAT_INVALID' });
    await expect(read(buildRpm({}).subarray(0, 120))).rejects.toMatchObject({ code: 'FORMAT_TRUNCATED' });
    await expect(read(Buffer.alloc(4096))).rejects.toMatchObject({ code: 'FORMAT_INVALID' });
  });
});
