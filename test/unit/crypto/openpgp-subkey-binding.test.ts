// Structure de la signature de liaison de la sous-clé : rpm 4.16 (Rocky 9) n'importe la clé que si la partie
// hachée de cette signature tient en 255 octets, et gpgv comme sqv n'acceptent la sous-clé que si la
// signature croisée est présente et valide (vérifié par test/e2e/publish/openpgp-key-clients.test.ts).

import * as openpgp from 'openpgp';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  detachSign,
  type GeneratedOpenPgpKey,
  generateOpenPgpKey,
  type OpenPgpKeyType,
  publicKeyBinary,
  readOpenPgpPublicKey,
  verifyDetached,
} from '#crypto/openpgp.js';

const DATE = new Date('2026-11-22T10:00:00Z');
const DAY = 86_400_000;
const VALIDITY_DAYS = 730;
const DATA = new TextEncoder().encode('repomd');
const RPM_MAX_HASHED_BYTES = 255;
const EMBEDDED_SIGNATURE = 32;
const STRONG_HASHES = [openpgp.enums.hash.sha256, openpgp.enums.hash.sha384, openpgp.enums.hash.sha512];

function bindingOf(key: openpgp.Key) {
  const subkey = key.subkeys[0];
  const binding = subkey?.bindingSignatures[0];
  if (subkey === undefined || binding === undefined) throw new Error('sous-clé sans signature de liaison');
  return { subkey, binding };
}

describe.each<OpenPgpKeyType>(['rsa4096', 'ed25519'])('liaison de la sous-clé de signature (%s)', (type) => {
  let generated: GeneratedOpenPgpKey;
  let key: openpgp.Key;
  beforeAll(async () => {
    generated = await generateOpenPgpKey({ name: 'Depot', type, date: DATE, validityDays: VALIDITY_DAYS });
    key = await openpgp.readKey({ armoredKey: generated.publicKey });
  }, 60_000);

  it('partie hachée de 255 octets au plus, dans toutes les formes publiées de la clé', async () => {
    const normalized = (await readOpenPgpPublicKey(generated.publicKey)).armored;
    const forms = [
      key,
      await openpgp.readKey({ armoredKey: normalized }),
      await openpgp.readKey({ binaryKey: await publicKeyBinary(generated.publicKey) }),
    ];
    for (const form of forms) {
      const { binding } = bindingOf(form);
      expect(binding.signatureData?.length).toBeLessThanOrEqual(RPM_MAX_HASHED_BYTES);
    }
  });

  it('signature croisée présente une seule fois, en zone non hachée, en SHA-256 ou plus', async () => {
    const { binding } = bindingOf(key);
    expect(binding.unhashedSubpackets.map((subpacket) => subpacket.type)).toEqual([EMBEDDED_SIGNATURE]);
    expect(binding.embeddedSignature?.signatureType).toBe(openpgp.enums.signature.keyBinding);
    expect(STRONG_HASHES).toContain(binding.embeddedSignature?.hashAlgorithm);
  });

  it('liaison en SHA-256 ou plus, réservée à la signature, datée et expirant comme la clé', async () => {
    const { subkey, binding } = bindingOf(key);
    expect(STRONG_HASHES).toContain(binding.hashAlgorithm);
    expect(binding.keyFlags).toEqual([openpgp.enums.keyFlags.signData]);
    expect(binding.created).toEqual(DATE);
    const expiration = new Date(DATE.getTime() + VALIDITY_DAYS * DAY);
    expect(await subkey.getExpirationTime(DATE)).toEqual(expiration);
    expect(await key.getExpirationTime()).toEqual(expiration);
  });

  it('une signature croisée retirée ou altérée rend les signatures de la sous-clé invalides', async () => {
    const signature = await detachSign(generated.privateKey, DATA, DATE);
    await expect(verifyDetached(generated.publicKey, DATA, signature, DATE)).resolves.toBeUndefined();

    const { binding } = bindingOf(key);
    const [cross] = binding.unhashedSubpackets;
    if (cross === undefined) throw new Error('signature croisée absente');
    const altered = Uint8Array.from(cross.body);
    altered[altered.length - 5] = (altered[altered.length - 5] ?? 0) ^ 1;
    for (const unhashedSubpackets of [[], [{ ...cross, body: altered }]]) {
      const stripped = await openpgp.readKey({ armoredKey: generated.publicKey });
      bindingOf(stripped).binding.unhashedSubpackets = unhashedSubpackets;
      await expect(verifyDetached(stripped.armor(), DATA, signature, DATE)).rejects.toMatchObject({
        code: 'OPENPGP_SIGNATURE_INVALID',
      });
    }
  });

  it('les signatures émises gardent une partie hachée de 255 octets au plus', async () => {
    const armoredSignature = await detachSign(generated.privateKey, DATA, DATE);
    const signature = await openpgp.readSignature({ armoredSignature });
    expect(signature.packets[0]?.signatureData?.length).toBeLessThanOrEqual(RPM_MAX_HASHED_BYTES);
  });
});
