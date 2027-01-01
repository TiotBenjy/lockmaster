import * as openpgp from 'openpgp';
import { LockmasterError } from '#domain/errors.js';
import { hasRpmReadableSignatures, rebindSigningSubkey, requirePortableSubkey } from './openpgp-subkey-binding.js';

// Primitives OpenPGP (docs/02 §3.3, docs/03 §5) : clés de signature des dépôts APT/RPM et de l'audit,
// signatures en clair (InRelease) et détachées en armure (Release.gpg, repomd.xml.asc), vérification
// avant bascule d'une génération (G3) et des index amont (invariant 8).
// - Clés v4 (les clés v6 de la RFC 9580 ne sont pas lues par le gpgv des clients Debian 12), avec une
//   sous-clé de signature et une expiration ; aucune sous-clé de chiffrement.
// - Clés privées jamais protégées par phrase de passe OpenPGP : le signataire les chiffre (seal, ADR-0009).
// - Vérification : la clé émettrice doit être valide à la date fournie (maintenant), pas seulement à la
//   date déclarée par la signature, choisie par le signataire (comme gpgv : EXPKEYSIG).
// Toute erreur de la bibliothèque est rendue par un code typé, sans son message.

export type OpenPgpKeyType = 'rsa4096' | 'ed25519';

/** Durée de validité des clés de dépôt (docs/03 §5 : 2 ans). */
export const OPENPGP_KEY_VALIDITY_DAYS = 730;
const MAX_VALIDITY_DAYS = 3650;
const DAY_SECONDS = 86_400;

export interface OpenPgpKeyRequest {
  name: string;
  email?: string;
  type: OpenPgpKeyType;
  date: Date;
  validityDays: number;
}

export interface GeneratedOpenPgpKey {
  /** Clé privée en armure, non chiffrée : à sceller immédiatement, jamais journalisée. */
  privateKey: string;
  publicKey: string;
  fingerprint: string;
  /** Certificat de révocation, remis une fois à l'opérateur pour conservation hors ligne (SEC-06). */
  revocationCertificate: string;
}

const keyInvalid = () => new LockmasterError('OPENPGP_KEY_INVALID', 'clé OpenPGP illisible ou inutilisable');
const signatureInvalid = () => new LockmasterError('OPENPGP_SIGNATURE_INVALID', 'signature OpenPGP invalide');
const signFailed = () => new LockmasterError('OPENPGP_SIGN_FAILED', 'signature OpenPGP impossible avec cette clé');

export async function generateOpenPgpKey(request: OpenPgpKeyRequest): Promise<GeneratedOpenPgpKey> {
  const { validityDays } = request;
  if (!Number.isSafeInteger(validityDays) || validityDays < 1 || validityDays > MAX_VALIDITY_DAYS) {
    throw new LockmasterError('OPENPGP_KEY_REQUEST_INVALID', `durée de validité de 1 à ${MAX_VALIDITY_DAYS} jours`);
  }
  if (!Number.isFinite(request.date.getTime())) {
    throw new LockmasterError('OPENPGP_KEY_REQUEST_INVALID', 'date de création invalide');
  }
  const userIDs = [request.email === undefined ? { name: request.name } : { name: request.name, email: request.email }];
  const algorithm =
    request.type === 'rsa4096'
      ? ({ type: 'rsa', rsaBits: 4096 } as const)
      : ({ type: 'ecc', curve: 'ed25519Legacy' } as const);
  const { privateKey, revocationCertificate } = await openpgp.generateKey({
    ...algorithm,
    userIDs,
    date: request.date,
    keyExpirationTime: validityDays * DAY_SECONDS,
    subkeys: [{ sign: true }],
    format: 'object',
  });
  await rebindSigningSubkey(privateKey, request.date);
  const publicKey = privateKey.toPublic().armor();
  const key = await openpgp.readKey({ armoredKey: publicKey });
  await requirePortableSubkey(key, request.date);
  return {
    privateKey: privateKey.armor(),
    publicKey,
    fingerprint: key.getFingerprint(),
    revocationCertificate,
  };
}

/** Type d'une clé publique (RSA 4096 ou Ed25519) : une rotation reprend celui de la clé remplacée. */
export async function openPgpKeyType(publicKey: string): Promise<OpenPgpKeyType> {
  let key: openpgp.Key;
  try {
    key = await openpgp.readKey({ armoredKey: publicKey });
  } catch {
    throw keyInvalid();
  }
  const info = key.getAlgorithmInfo();
  if (info.algorithm === 'eddsaLegacy') return 'ed25519';
  if (info.algorithm === 'rsaEncryptSign' && info.bits === 4096) return 'rsa4096';
  throw keyInvalid();
}

export interface OpenPgpPublicKeyInfo {
  fingerprint: string;
  /** Armure réécrite par la bibliothèque : aucun texte d'origine autour ni en en-tête. */
  armored: string;
  /** Date de création de la clé primaire (ms). */
  createdAt: number;
  /** Expiration de la clé primaire (ms), null si elle n'expire pas. */
  expiresAt: number | null;
}

/** Clé publique OpenPGP seule : un seul bloc d'armure public, une seule clé, aucune partie privée. */
async function readSinglePublicKey(publicKey: string): Promise<openpgp.Key> {
  const blocks = publicKey.match(/-----BEGIN PGP [A-Z ]+-----/g) ?? [];
  if (blocks.length !== 1 || blocks[0] !== '-----BEGIN PGP PUBLIC KEY BLOCK-----') throw keyInvalid();
  let keys: openpgp.Key[];
  try {
    keys = await openpgp.readKeys({ armoredKeys: publicKey });
  } catch {
    throw keyInvalid();
  }
  const [key] = keys;
  if (keys.length !== 1 || key === undefined || key.isPrivate()) throw keyInvalid();
  return key;
}

/**
 * Empreinte d'une clé publique OpenPGP seule : l'application vérifie ainsi la partie publique rendue par
 * le signataire avant de la garder.
 */
export async function openPgpFingerprint(publicKey: string): Promise<string> {
  return (await readSinglePublicKey(publicKey)).getFingerprint();
}

/** Clé publique seule lue et normalisée : ce qui est gardé vient de la clé, pas du texte reçu. */
export async function readOpenPgpPublicKey(publicKey: string): Promise<OpenPgpPublicKeyInfo> {
  const key = await readSinglePublicKey(publicKey);
  let expiration: Date | number | null;
  try {
    expiration = await key.getExpirationTime();
  } catch {
    throw keyInvalid();
  }
  const expiresAt = expiration instanceof Date ? expiration.getTime() : null;
  return {
    fingerprint: key.getFingerprint(),
    armored: key.armor(),
    createdAt: key.getCreationTime().getTime(),
    expiresAt,
  };
}

/**
 * Vrai si rpm 4.16 (Rocky 9) sait relire les signatures de la clé (docs/03 §5) : faux pour une clé créée
 * avant la correction de la liaison, que `rpm --import` refuse.
 */
export async function isOpenPgpKeyReadableByRpm(publicKey: string): Promise<boolean> {
  return hasRpmReadableSignatures(await readSinglePublicKey(publicKey));
}

/**
 * Forme binaire d'une clé publique seule (trousseau `.gpg` lu par `Signed-By` d'apt, docs/03 §2.5) :
 * paquets OpenPGP de la clé, sans armure.
 */
export async function publicKeyBinary(publicKey: string): Promise<Uint8Array> {
  return (await readSinglePublicKey(publicKey)).write();
}

async function readSigningKey(armoredKey: string): Promise<openpgp.PrivateKey> {
  let key: openpgp.PrivateKey;
  try {
    key = await openpgp.readPrivateKey({ armoredKey });
  } catch {
    throw keyInvalid();
  }
  if (!key.isDecrypted()) throw keyInvalid();
  return key;
}

/** Trousseau en armure : une ou plusieurs clés publiques (deux pendant une rotation, docs/03 §5). */
async function readVerificationKeys(armoredKeys: string): Promise<openpgp.Key[]> {
  const blocks = armoredKeys.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----/g);
  if (!blocks) throw keyInvalid();
  try {
    return (await Promise.all(blocks.map((block) => openpgp.readKeys({ armoredKeys: block })))).flat();
  } catch {
    throw keyInvalid();
  }
}

async function signWith<T>(sign: () => Promise<T>): Promise<T> {
  try {
    return await sign();
  } catch {
    throw signFailed();
  }
}

/** Signature en clair (InRelease). */
export async function clearsign(privateKey: string, text: string, date: Date): Promise<string> {
  const signingKeys = await readSigningKey(privateKey);
  const message = await openpgp.createCleartextMessage({ text });
  return signWith(() => openpgp.sign({ message, signingKeys, date, format: 'armored' }));
}

/** Signature détachée en armure (Release.gpg, repomd.xml.asc, points de contrôle d'audit). */
export async function detachSign(privateKey: string, data: Uint8Array, date: Date): Promise<string> {
  const signingKeys = await readSigningKey(privateKey);
  const message = await openpgp.createMessage({ binary: data });
  return signWith(() => openpgp.sign({ message, signingKeys, date, detached: true, format: 'armored' }));
}

/**
 * Signature détachée binaire, sans armure : un seul paquet de signature v4, la forme attendue dans l'en-tête
 * de signature d'un RPM (RSAHEADER, docs/03 §3.4).
 */
export async function detachSignBinary(privateKey: string, data: Uint8Array, date: Date): Promise<Uint8Array> {
  const signingKeys = await readSigningKey(privateKey);
  const message = await openpgp.createMessage({ binary: data });
  return signWith(() => openpgp.sign({ message, signingKeys, date, detached: true, format: 'binary' }));
}

/** Empreintes qu'une signature de cette clé peut annoncer : clé primaire, puis sous-clés. */
export async function signingFingerprints(publicKey: string): Promise<string[]> {
  const keys = await readVerificationKeys(publicKey);
  return keys.flatMap((key) => key.getKeys().map((part) => part.getFingerprint()));
}

/**
 * Empreinte de l'émetteur annoncé par une signature binaire unique (sous-paquet 33), NON VÉRIFIÉE : dit quelle
 * clé chercher, jamais que la signature est valide. Undefined si elle est illisible ou ne l'annonce pas.
 */
export async function signatureIssuer(binarySignature: Uint8Array): Promise<string | undefined> {
  let signature: openpgp.Signature;
  try {
    signature = await openpgp.readSignature({ binarySignature });
  } catch {
    return undefined;
  }
  const issuer = signature.packets.length === 1 ? signature.packets[0]?.issuerFingerprint : undefined;
  return issuer ? Buffer.from(issuer).toString('hex') : undefined;
}

type Verification = Awaited<ReturnType<typeof openpgp.verify>>;

/**
 * Au moins une signature cryptographiquement valide dont la clé émettrice (sous-clé comprise) est
 * valide à `now` : ni expirée, ni révoquée.
 */
async function requireCurrentSignature(result: Verification, keys: openpgp.Key[], now: Date): Promise<void> {
  for (const signature of result.signatures) {
    const valid = await signature.verified.then(
      () => true,
      () => false,
    );
    if (!valid) continue;
    for (const key of keys) {
      const current = await key.getSigningKey(signature.keyID, now).then(
        () => true,
        () => false,
      );
      if (current) return;
    }
  }
  throw signatureInvalid();
}

const CLEARSIGNED = /^-----BEGIN PGP SIGNED MESSAGE-----\n[\s\S]*\n-----END PGP SIGNATURE-----\n?$/;
const DELIMITERS = [
  '-----BEGIN PGP SIGNED MESSAGE-----',
  '-----BEGIN PGP SIGNATURE-----',
  '-----END PGP SIGNATURE-----',
];

/** Un seul message signé : armure au début et à la fin, chaque délimiteur présent exactement une fois. */
function isSingleClearsigned(signed: string): boolean {
  return CLEARSIGNED.test(signed) && DELIMITERS.every((line) => signed.indexOf(line) === signed.lastIndexOf(line));
}

/**
 * Vérifie une signature en clair et rend le texte signé ; seule cette valeur rendue est fiable. Tout
 * octet hors de l'armure est refusé. Les espaces de fin de ligne ne sont pas couverts par la signature
 * (RFC 4880 §7.1) et sont retirés de la valeur rendue.
 */
export async function verifyClearsigned(publicKeys: string, signed: string, now: Date): Promise<string> {
  const verificationKeys = await readVerificationKeys(publicKeys);
  if (!isSingleClearsigned(signed)) throw signatureInvalid();
  let result: Verification;
  try {
    const message = await openpgp.readCleartextMessage({ cleartextMessage: signed });
    result = await openpgp.verify({ message, verificationKeys, date: now });
  } catch {
    throw signatureInvalid();
  }
  await requireCurrentSignature(result, verificationKeys, now);
  return result.data as string;
}

async function readDetached(signature: string): Promise<openpgp.Signature> {
  try {
    return await openpgp.readSignature({ armoredSignature: signature });
  } catch {
    throw signatureInvalid();
  }
}

async function checkDetached(keys: openpgp.Key[], data: Uint8Array, parsed: openpgp.Signature, date: Date) {
  let result: Verification;
  try {
    const message = await openpgp.createMessage({ binary: data });
    result = await openpgp.verify({ message, signature: parsed, verificationKeys: keys, date });
  } catch {
    throw signatureInvalid();
  }
  await requireCurrentSignature(result, keys, date);
}

/** Vérifie une signature détachée en armure sur `data` ; lève OPENPGP_SIGNATURE_INVALID sinon. */
export async function verifyDetached(
  publicKeys: string,
  data: Uint8Array,
  signature: string,
  now: Date,
): Promise<void> {
  const verificationKeys = await readVerificationKeys(publicKeys);
  await checkDetached(verificationKeys, data, await readDetached(signature), now);
}

async function readDetachedBinary(signature: Uint8Array): Promise<openpgp.Signature> {
  try {
    return await openpgp.readSignature({ binarySignature: signature });
  } catch {
    throw signatureInvalid();
  }
}

/** Date de création, choisie par l'émetteur, d'une signature détachée binaire unique. */
export async function binarySignatureDate(signature: Uint8Array): Promise<Date> {
  const { packets } = await readDetachedBinary(signature);
  const created = packets.length === 1 ? packets[0]?.created : null;
  if (!(created instanceof Date)) throw signatureInvalid();
  return created;
}

/**
 * Vérifie une signature détachée binaire (RSAHEADER d'un RPM, docs/03 §3.4) contre la clé publique d'un dépôt ;
 * lève OPENPGP_SIGNATURE_INVALID sinon.
 */
export async function verifyDetachedBinary(
  publicKey: string,
  data: Uint8Array,
  signature: Uint8Array,
  now: Date,
): Promise<void> {
  const verificationKeys = await readVerificationKeys(publicKey);
  await checkDetached(verificationKeys, data, await readDetachedBinary(signature), now);
}

/**
 * Signature détachée unique, émise par la seule clé d'empreinte `fingerprint` (points de contrôle d'audit,
 * SEC-21) : vérifiée à sa propre date de création, qui est rendue. La clé doit être valide à cette date :
 * une clé d'audit expirée depuis garde ses anciens points de contrôle vérifiables, une révocation forte
 * (certificat de révocation, compromission) les invalide tous. La date est choisie par le signataire :
 * l'appelant la compare à l'horodatage qu'elle doit attester.
 */
export async function verifyDetachedSignedAt(
  publicKey: string,
  fingerprint: string,
  data: Uint8Array,
  signature: string,
): Promise<Date> {
  const keys = await readVerificationKeys(publicKey);
  if (keys.length !== 1 || keys[0]?.getFingerprint() !== fingerprint) throw keyInvalid();
  const parsed = await readDetached(signature);
  const created = parsed.packets.length === 1 ? parsed.packets[0]?.created : null;
  if (!(created instanceof Date)) throw signatureInvalid();
  await checkDetached(keys, data, parsed, created);
  return created;
}
