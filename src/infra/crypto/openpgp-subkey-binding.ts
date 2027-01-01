import * as openpgp from 'openpgp';
import { LockmasterError } from '#domain/errors.js';

// Signature de liaison de la sous-clé de signature, refaite pour rpm 4.16 (Rocky 9).
//
// OpenPGP.js place la signature croisée (sous-paquet 32 : la sous-clé signe la clé primaire) dans la partie
// hachée de la liaison, qui dépasse alors 255 octets. Or rpm 4.16 garde la taille de cette partie dans un
// `uint8_t` (rpmio/digest.h, `pgpDigParams_s.hashlen`, rempli par `pgpPrtSig` de rpmio/rpmpgp.c) : la taille
// est tronquée, `pgpVerifySignature` calcule un autre condensat et la clé entière est refusée.
// GnuPG écrit ce sous-paquet en zone non hachée : même forme ici.
//
// Hors de la partie hachée, la signature croisée reste protégée par elle-même : elle est faite par la
// sous-clé sur les deux clés. La retirer ou l'altérer rend la sous-clé inutilisable (gpgv, sqv, OpenPGP.js),
// sans permettre d'en faire accepter une autre.

/** Plus grande partie hachée que rpm 4.16 sait relire : en-tête de signature v4 (6 octets) compris. */
const RPM_MAX_HASHED_BYTES = 255;

/** Type du sous-paquet (`enums.signatureSubpacket.embeddedSignature` d'OpenPGP.js, absent de ses types). */
const EMBEDDED_SIGNATURE = 32;

interface SubkeyBindingData {
  key: openpgp.PublicKeyPacket | openpgp.SecretKeyPacket;
  bind: openpgp.PublicSubkeyPacket | openpgp.SecretSubkeyPacket;
}

/**
 * Forme réelle de `SignaturePacket.sign` (openpgp 6.3.3, src/packet/signature.js) : le type publié par la
 * bibliothèque omet `config`, sans lequel l'appel échoue pour une clé v4, et décrit `data` comme des octets.
 */
interface BindingSigner {
  sign(
    key: openpgp.PublicKeyPacket | openpgp.SecretKeyPacket,
    data: SubkeyBindingData,
    date: Date,
    detached: boolean,
    config: openpgp.Config,
  ): Promise<void>;
}

const bindingInvalid = () =>
  new LockmasterError('OPENPGP_KEY_INVALID', 'sous-clé de signature OpenPGP mal liée à la clé primaire');

function signingSubkey(key: openpgp.Key) {
  const [subkey] = key.subkeys;
  const binding = subkey?.bindingSignatures[0];
  if (key.subkeys.length !== 1 || subkey === undefined || binding === undefined) throw bindingInvalid();
  return { subkey, binding };
}

/** Refait, dans `privateKey`, la signature de liaison avec la signature croisée en zone non hachée. */
export async function rebindSigningSubkey(privateKey: openpgp.PrivateKey, date: Date): Promise<void> {
  const { subkey, binding } = signingSubkey(privateKey);
  const crossSignature = binding.embeddedSignature;
  if (crossSignature === null) throw bindingInvalid();

  binding.embeddedSignature = null;
  // `sign` ajoute sa propre notation de sel et refuse d'en trouver une.
  binding.rawNotations = [];
  const signer = binding as unknown as BindingSigner;
  const data = { key: privateKey.keyPacket, bind: subkey.keyPacket };
  await signer.sign(privateKey.keyPacket, data, date, false, openpgp.config);

  binding.embeddedSignature = crossSignature;
  binding.unhashedSubpackets = [{ type: EMBEDDED_SIGNATURE, critical: false, body: crossSignature.write() }];
}

/**
 * Parties hachées de 255 octets au plus, pour toutes les liaisons de sous-clés et toutes les
 * autocertifications d'identités. rpm 4.16 ne vérifie que les liaisons (`pgpVerifySelf`) ; les
 * autocertifications passent par la même structure, donc elles gardent la même limite par précaution.
 */
export function hasRpmReadableSignatures(key: openpgp.Key): boolean {
  const certifications = key.users.flatMap((user) => user.selfCertifications);
  const bindings = key.subkeys.flatMap((subkey) => subkey.bindingSignatures);
  return [...certifications, ...bindings].every((signature) => {
    const hashedBytes = signature.signatureData?.length ?? Number.POSITIVE_INFINITY;
    return hashedBytes <= RPM_MAX_HASHED_BYTES;
  });
}

/**
 * Contrôle la clé publique telle qu'elle sera distribuée, relue depuis son armure : liaison et signature
 * croisée valides, parties hachées lisibles par rpm 4.16. Une mise à jour d'OpenPGP.js qui changerait la forme
 * de la liaison empêche ainsi de créer la clé, au lieu de livrer une clé refusée par les clients.
 */
export async function requirePortableSubkey(publicKey: openpgp.Key, date: Date): Promise<void> {
  const { subkey } = signingSubkey(publicKey);
  if (!hasRpmReadableSignatures(publicKey)) throw bindingInvalid();
  try {
    await publicKey.getSigningKey(subkey.getKeyID(), date);
  } catch {
    throw bindingInvalid();
  }
}
