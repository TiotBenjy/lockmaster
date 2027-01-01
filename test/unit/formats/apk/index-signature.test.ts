import { gunzipSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { buildApkIndexArchive } from '#formats/apk/index-builder.js';
import { readSignedApkIndex, signedApkIndex } from '#formats/apk/index-signature.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { writeCanonicalTar } from '#formats/common/tar-canonical.js';

// APKINDEX.tar.gz complet (docs/03 §4.3) : flux de signature, puis flux signé, et rien d'autre.

const KEY_FILE = 'lockmaster-interne-20270101-0123abcd.rsa.pub';
const SIGNATURE = Buffer.alloc(512, 0x5a);
const index = buildApkIndexArchive('test', []);
const signed = signedApkIndex({ keyFile: KEY_FILE, signature: SIGNATURE, index });
const read = (bytes: Uint8Array) => readSignedApkIndex(bytes, { limits: DEFAULT_LIMITS });

const signatureTar = (entries: readonly { path: string; data: Uint8Array }[], endMarker = false) =>
  writeCanonicalTar(
    entries.map((entry) => ({ ...entry, mode: 0o644 })),
    { endMarker },
  );
const stored = (tar: Uint8Array) => gzipSync(tar, { level: 0 });
const signatureEntry = { path: `.SIGN.RSA256.${KEY_FILE}`, data: SIGNATURE };
const hiddenIndex = { path: 'APKINDEX', data: Buffer.from('P:x\n') };

describe('APKINDEX.tar.gz signé', () => {
  it('se relit : nom de clé, signature, et octets exacts du flux signé', async () => {
    const content = await read(signed);
    expect(content.keyFile).toBe(KEY_FILE);
    expect(Buffer.from(content.signature).equals(SIGNATURE)).toBe(true);
    expect(Buffer.from(content.index).equals(index)).toBe(true);
  });

  it('forme un seul tar une fois décompressé : pas de bloc de fin après la signature', () => {
    const tar = gunzipSync(signed);
    expect(tar.toString('latin1', 0, 13)).toBe('.SIGN.RSA256.');
    expect(tar.toString('latin1', 1024, 1035)).toBe('DESCRIPTION');
  });

  it.each(['../x.rsa.pub', 'x.pub', '.rsa.pub', `${'a'.repeat(90)}.rsa.pub`])('refuse le nom de clé %s', (keyFile) => {
    expect(() => signedApkIndex({ keyFile, signature: SIGNATURE, index })).toThrow(
      expect.objectContaining({ code: 'FORMAT_INVALID' }),
    );
  });

  it.each([
    ['index seul', index],
    ['signature seule', stored(signatureTar([signatureEntry]))],
    ['bloc de fin dans le premier flux', Buffer.concat([stored(signatureTar([signatureEntry], true)), index])],
    ['entrée en trop', Buffer.concat([stored(signatureTar([signatureEntry, hiddenIndex])), index])],
    [
      'signature SHA-1',
      Buffer.concat([stored(signatureTar([{ path: `.SIGN.RSA.${KEY_FILE}`, data: SIGNATURE }])), index]),
    ],
    ['premier flux compressé autrement', Buffer.concat([gzipSync(signatureTar([signatureEntry])), index])],
    ['fichier vide', new Uint8Array()],
  ])('refuse : %s', async (_label, bytes) => {
    await expect(read(bytes)).rejects.toThrow(expect.objectContaining({ code: expect.stringMatching(/^FORMAT_/) }));
  });
});
