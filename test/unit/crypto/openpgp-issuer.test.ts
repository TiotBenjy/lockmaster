import * as openpgp from 'openpgp';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  detachSignBinary,
  type GeneratedOpenPgpKey,
  generateOpenPgpKey,
  signatureIssuer,
  signingFingerprints,
} from '#crypto/openpgp.js';

const DATE = new Date('2027-01-01T00:00:00Z');
const DATA = new TextEncoder().encode('en-tête');

let key: GeneratedOpenPgpKey;
beforeAll(async () => {
  key = await generateOpenPgpKey({ name: 'test', type: 'ed25519', date: DATE, validityDays: 30 });
});

describe('émetteur annoncé par une signature', () => {
  it('est la sous-clé de signature, listée avec la clé primaire', async () => {
    const fingerprints = await signingFingerprints(key.publicKey);
    const parsed = await openpgp.readKey({ armoredKey: key.publicKey });
    const subkeys = parsed.getSubkeys().map((subkey) => subkey.getFingerprint());
    expect(subkeys).toHaveLength(1);
    expect(fingerprints).toEqual([key.fingerprint, ...subkeys]);
    expect(await signatureIssuer(await detachSignBinary(key.privateKey, DATA, DATE))).toBe(subkeys[0]);
  });

  it("est absent d'octets illisibles ou de plusieurs signatures", async () => {
    const signature = await detachSignBinary(key.privateKey, DATA, DATE);
    expect(await signatureIssuer(new Uint8Array())).toBeUndefined();
    expect(await signatureIssuer(signature.subarray(0, 20))).toBeUndefined();
    expect(await signatureIssuer(Buffer.concat([signature, signature]))).toBeUndefined();
  });

  it('refuse une clé illisible', async () => {
    await expect(signingFingerprints('pas une clé')).rejects.toMatchObject({ code: 'OPENPGP_KEY_INVALID' });
  });
});
