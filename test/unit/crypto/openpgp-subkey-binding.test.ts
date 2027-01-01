// Structure de la signature de liaison de la sous-clé : rpm 4.16 (Rocky 9) n'importe la clé que si la partie
// hachée de cette signature tient en 255 octets, et gpgv comme sqv n'acceptent la sous-clé que si la
// signature croisée est présente et valide (vérifié par test/e2e/publish/openpgp-key-clients.test.ts).

import * as openpgp from 'openpgp';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  detachSign,
  type GeneratedOpenPgpKey,
  generateOpenPgpKey,
  isOpenPgpKeyReadableByRpm,
  type OpenPgpKeyType,
  publicKeyBinary,
  readOpenPgpPublicKey,
  verifyDetached,
} from '#crypto/openpgp.js';
import { rebindSigningSubkey, requirePortableSubkey } from '#crypto/openpgp-subkey-binding.js';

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

/** Clé telle que la rend OpenPGP.js, avant notre correction ; `notationBytes` agrandit l'autocertification. */
async function rawLibraryKey(type: OpenPgpKeyType, notationBytes = 0): Promise<openpgp.PrivateKey> {
  const algorithm =
    type === 'rsa4096' ? ({ type: 'rsa', rsaBits: 4096 } as const) : ({ type: 'ecc', curve: 'ed25519Legacy' } as const);
  const notation = {
    name: 'test@example.org',
    value: new Uint8Array(notationBytes),
    humanReadable: false,
    critical: false,
  };
  const { privateKey } = await openpgp.generateKey({
    ...algorithm,
    userIDs: [{ name: 'Brute' }],
    date: DATE,
    subkeys: [{ sign: true }],
    signatureNotations: notationBytes === 0 ? [] : [notation],
    format: 'object',
  });
  return privateKey;
}

const publicForm = (key: openpgp.Key) => openpgp.readKey({ armoredKey: key.toPublic().armor() });
const REFUSED = { code: 'OPENPGP_KEY_INVALID' };

describe.each<OpenPgpKeyType>(['rsa4096', 'ed25519'])('contrôle avant de rendre la clé (%s)', (type) => {
  let raw: openpgp.PrivateKey;
  let corrected: openpgp.Key;
  beforeAll(async () => {
    raw = await rawLibraryKey(type);
    const privateKey = await openpgp.readPrivateKey({ armoredKey: raw.armor() });
    await rebindSigningSubkey(privateKey, DATE);
    corrected = await publicForm(privateKey);
  }, 60_000);

  it('accepte la liaison refaite, refuse la clé brute de la bibliothèque', async () => {
    await expect(requirePortableSubkey(corrected, DATE)).resolves.toBeUndefined();
    await expect(requirePortableSubkey(await publicForm(raw), DATE)).rejects.toMatchObject(REFUSED);
  });

  it('refuse une signature croisée retirée', async () => {
    const stripped = await publicForm(corrected);
    bindingOf(stripped).binding.unhashedSubpackets = [];
    await expect(requirePortableSubkey(await publicForm(stripped), DATE)).rejects.toMatchObject(REFUSED);
  });

  it('refuse une signature croisée altérée', async () => {
    const altered = await publicForm(corrected);
    const body = bindingOf(altered).binding.unhashedSubpackets[0]?.body;
    if (body === undefined) throw new Error('signature croisée absente');
    body[body.length - 5] = (body[body.length - 5] ?? 0) ^ 1;
    await expect(requirePortableSubkey(await publicForm(altered), DATE)).rejects.toMatchObject(REFUSED);
  });

  it('isOpenPgpKeyReadableByRpm distingue les deux formes', async () => {
    expect(await isOpenPgpKeyReadableByRpm(corrected.armor())).toBe(true);
    expect(await isOpenPgpKeyReadableByRpm(raw.toPublic().armor())).toBe(false);
  });
});

describe("taille hachée de l'autocertification de l'identité", () => {
  it.each<OpenPgpKeyType>(['rsa4096', 'ed25519'])(
    '%s : 255 octets au plus sur une clé générée',
    async (type) => {
      const generated = await generateOpenPgpKey({ name: 'D'.repeat(200), type, date: DATE, validityDays: 730 });
      const key = await openpgp.readKey({ armoredKey: generated.publicKey });
      const sizes = key.users.flatMap((user) => user.selfCertifications.map((one) => one.signatureData?.length));
      expect(sizes).toHaveLength(1);
      expect(sizes[0]).toBeLessThanOrEqual(RPM_MAX_HASHED_BYTES);
    },
    60_000,
  );

  it('refuse une autocertification trop longue, liaison par ailleurs correcte', async () => {
    const key = await rawLibraryKey('ed25519', 200);
    await rebindSigningSubkey(key, DATE);
    const published = await publicForm(key);
    expect(bindingOf(published).binding.signatureData?.length).toBeLessThanOrEqual(RPM_MAX_HASHED_BYTES);
    await expect(requirePortableSubkey(published, DATE)).rejects.toMatchObject(REFUSED);
    expect(await isOpenPgpKeyReadableByRpm(published.armor())).toBe(false);
  });
});
