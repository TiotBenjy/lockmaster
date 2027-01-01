import { z } from 'zod';
import { LockmasterError } from './errors.js';
import { MAX_REPOSITORY_NAME_LENGTH } from './repository-name.js';
import { APK_ARCH } from './signing-key.js';

// Protocole du socket du signataire (ADR-0009), partagé par src/signer/ et src/infra/signer-client/ :
// une requête par connexion, message JSON précédé de sa longueur (4 octets big-endian), 16 Mio au
// plus, validé par zod des deux côtés (schémas stricts : tout champ inconnu est refusé). Opérations :
// ping, status, list-keys, generate-key, rotate-key, retire-key, log ; sign arrive avec ses contrôles par
// type de demande. Aucune n'exporte de clé privée ni ne modifie l'identité d'une clé.

export const MAX_FRAME_BYTES = 16 * 1024 * 1024;
const HEADER_BYTES = 4;

const OPERATIONS = ['ping', 'status', 'list-keys', 'generate-key', 'rotate-key', 'retire-key', 'sign', 'log'];
const IMPLEMENTED = new Set(['ping', 'status', 'list-keys', 'generate-key', 'rotate-key', 'retire-key', 'sign', 'log']);
const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);
const repositoryName = z.string().min(1).max(MAX_REPOSITORY_NAME_LENGTH);
const channelName = z.string().min(1).max(63);

const keyId = z.string().regex(/^[0-9A-Za-z_-]{1,64}$/);
/** Base64 d'un contenu à signer : la place qui reste dans une trame de 16 Mio, contexte compris. */
const MAX_BASE64_LENGTH = 15 * 1024 * 1024;
/**
 * Plus grand contenu signable passé en base64 (11,25 Mio). Un en-tête RPM plus grand, admis jusqu'à 64 Mio à
 * la lecture (docs/03 §3.1), ne peut pas être re-signé (ADR-0009, précision du 2027-01-01).
 */
export const MAX_SIGNED_CONTENT_BYTES = (MAX_BASE64_LENGTH / 4) * 3;
/** Base64 canonique (réencodage identique), non vide. */
const base64 = z
  .string()
  .min(4)
  .max(MAX_BASE64_LENGTH)
  .refine((value) => Buffer.from(value, 'base64').toString('base64') === value);
const identitySchema = z.strictObject({
  repoName: z.string().max(MAX_REPOSITORY_NAME_LENGTH),
  repoFormat: z.enum(['deb', 'rpm', 'apk']),
  originLabel: z.string().max(128),
  allowedNames: z.array(z.string().max(128)).max(256),
});

/** Contexte d'un index publié par architecture (APKINDEX, repomd.xml). */
const archIndexContext = z.strictObject({
  repo: repositoryName,
  channel: channelName,
  generation: z.number().int().min(0),
  arch: z.string().regex(APK_ARCH),
});

// Demandes de signature (ADR-0009) : chaque type a ses contrôles côté signataire. `context` est le
// contexte déclaré, journalisé avec la signature. Union discriminée par `kind` : seul le schéma du type
// demandé est évalué (le base64 d'un contenu n'est décodé qu'une fois).
const signRequestSchema = z.discriminatedUnion('kind', [
  z.strictObject({
    op: z.literal('sign'),
    keyId,
    kind: z.literal('apt-release'),
    // Même plafond que le lecteur de Release (maxControlTextBytes, 1 Mio) : rien de plus n'est encodé.
    content: z
      .string()
      .min(1)
      .max(1024 * 1024),
    context: z.strictObject({
      repo: repositoryName,
      channel: channelName,
      generation: z.number().int().min(0),
    }),
  }),
  z.strictObject({
    op: z.literal('sign'),
    keyId,
    kind: z.literal('audit-checkpoint'),
    checkpoint: z.strictObject({ seq: z.number().int().min(1), hash: sha256Hex, at: z.number().int().min(0) }),
  }),
  // RSA APK : octets compressés du flux gzip n°2 d'APKINDEX.tar.gz, en base64. Les paquets APK ne sont
  // pas signés (ADR-0017) : apk ne vérifie pas leur signature à l'installation depuis un dépôt.
  z.strictObject({
    op: z.literal('sign'),
    keyId,
    kind: z.literal('apk-index'),
    content: base64,
    context: archIndexContext,
  }),
  // Texte de repomd.xml, même plafond que son lecteur (MAX_REPOMD_LENGTH, src/formats/rpm/repomd.ts).
  z.strictObject({
    op: z.literal('sign'),
    keyId,
    kind: z.literal('rpm-repomd'),
    content: z
      .string()
      .min(1)
      .max(64 * 1024),
    context: archIndexContext,
  }),
  // En-tête principal d'un RPM, magie comprise, en base64. Nom, version et architecture ne sont pas déclarés :
  // le signataire les lit dans l'en-tête.
  z.strictObject({
    op: z.literal('sign'),
    keyId,
    kind: z.literal('rpm-header'),
    content: base64,
    context: z.strictObject({ repo: repositoryName }),
  }),
]);

const requestSchema = z.union([
  z.strictObject({ op: z.literal('ping') }),
  z.strictObject({ op: z.literal('status') }),
  z.strictObject({ op: z.literal('list-keys') }),
  z.strictObject({
    op: z.literal('generate-key'),
    purpose: z.literal('repo'),
    kind: z.enum(['openpgp', 'apk-rsa']),
    algorithm: z.enum(['rsa4096', 'ed25519']).optional(),
    identity: identitySchema,
  }),
  z.strictObject({ op: z.literal('generate-key'), purpose: z.literal('audit') }),
  z.strictObject({ op: z.literal('rotate-key'), keyId }),
  z.strictObject({ op: z.literal('retire-key'), keyId }),
  z.strictObject({ op: z.literal('log'), afterSeq: z.number().int().min(0), limit: z.number().int().min(1).max(1000) }),
  signRequestSchema,
]);
export type SignerRequest = z.infer<typeof requestSchema>;
export type GenerateKeyRequest = Extract<SignerRequest, { op: 'generate-key' }>;
export type SignRequest = Extract<SignerRequest, { op: 'sign' }>;

// Résultats, validés par le client (src/infra/signer-client/).
export const publicKeySchema = z.strictObject({
  id: keyId,
  kind: z.enum(['openpgp', 'apk-rsa']),
  purpose: z.enum(['repo', 'audit']),
  fingerprint: z.string().regex(/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/),
  publicKey: z.string().max(64 * 1024),
  identity: identitySchema.nullable(),
  state: z.enum(['active', 'rotating_in', 'rotating_out', 'retired']),
  createdAt: z.number().int(),
  expiresAt: z.number().int().nullable(),
});
export type PublicSigningKey = z.infer<typeof publicKeySchema>;

export const generatedKeySchema = z.strictObject({
  key: publicKeySchema,
  /** Certificat de révocation OpenPGP, rendu une seule fois et jamais stocké par le signataire (SEC-06). */
  revocationCertificate: z
    .string()
    .max(64 * 1024)
    .optional(),
});

const journalHeadSchema = z
  .strictObject({ seq: z.number().int().min(1), hash: z.string().regex(/^[0-9a-f]{64}$/) })
  .nullable();

export const statusSchema = z.strictObject({
  keys: z.strictObject({
    active: z.number().int().min(0),
    rotating_in: z.number().int().min(0),
    rotating_out: z.number().int().min(0),
    retired: z.number().int().min(0),
  }),
  journalHead: journalHeadSchema,
});

/** apt-release : InRelease (signature en clair) et Release.gpg (signature détachée en armure). */
export const aptReleaseSignatureSchema = z.strictObject({
  inRelease: z.string().max(8 * 1024 * 1024),
  releaseGpg: z.string().max(64 * 1024),
});

/** audit-checkpoint : charge signée (JSON canonique de {seq, hash, at}) et signature détachée en armure. */
export const checkpointSignatureSchema = z.strictObject({
  payload: z.string().max(1024),
  signature: z.string().max(64 * 1024),
});

/** apk-index : signature RSA PKCS#1 v1.5 SHA-256 en base64 (contenu de `.SIGN.RSA256.<clé>`). */
export const apkSignatureSchema = z.strictObject({ signature: z.string().max(2048) });

/** rpm-repomd : signature détachée en armure (contenu de `repomd.xml.asc`). */
export const rpmRepomdSignatureSchema = z.strictObject({
  signature: z
    .string()
    .startsWith('-----BEGIN PGP SIGNATURE-----')
    .max(64 * 1024),
});

/** rpm-header : paquet de signature OpenPGP v4 en base64 (valeur de `RSAHEADER`). */
export const rpmHeaderSignatureSchema = z.strictObject({ signature: base64.max(4096) });

export const logSchema = z.strictObject({
  entries: z.array(
    z.strictObject({
      seq: z.number().int().min(1),
      at: z.number().int(),
      keyId: keyId.nullable(),
      kind: z.string().max(32),
      contentSha256: z.string().regex(/^[0-9a-f]{64}$/),
      request: z.record(z.string(), z.unknown()),
      outcome: z.enum(['signed', 'refused', 'done']),
      reason: z.string().max(512).optional(),
      prevHash: z.string().regex(/^[0-9a-f]{64}$/),
      hash: z.string().regex(/^[0-9a-f]{64}$/),
    }),
  ),
  head: journalHeadSchema,
});

const responseSchema = z.union([
  z.strictObject({ ok: z.literal(true), result: z.record(z.string(), z.unknown()) }),
  z.strictObject({ ok: z.literal(false), error: z.strictObject({ code: z.string(), message: z.string() }) }),
]);
export type SignerResponse = z.infer<typeof responseSchema>;

const fail = (code: string, message: string) => new LockmasterError(code, message);

export function encodeFrame(message: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  if (body.length > MAX_FRAME_BYTES) throw fail('SIGNER_FRAME_TOO_LARGE', 'message de plus de 16 Mio');
  const header = Buffer.alloc(HEADER_BYTES);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

/** Accumule les octets reçus et rend l'unique message de la connexion dès qu'il est complet. */
export class FrameReader {
  readonly #limit: number;
  #chunks: Buffer[] = [];
  #size = 0;
  #expected: number | undefined;
  #done = false;

  /** `limit` : taille maximale du message, jamais au-delà de 16 Mio. */
  constructor(limit = MAX_FRAME_BYTES) {
    this.#limit = Math.min(limit, MAX_FRAME_BYTES);
  }

  push(chunk: Buffer): unknown | undefined {
    if (this.#done) throw fail('SIGNER_FRAME_INVALID', 'une seule requête par connexion');
    this.#chunks.push(chunk);
    this.#size += chunk.length;
    if (this.#expected === undefined && this.#size >= HEADER_BYTES) {
      this.#expected = Buffer.concat(this.#chunks).readUInt32BE(0);
      if (this.#expected > this.#limit) {
        throw fail('SIGNER_FRAME_TOO_LARGE', `message de plus de ${this.#limit} octets`);
      }
    }
    if (this.#expected === undefined || this.#size < HEADER_BYTES + this.#expected) return undefined;
    if (this.#size > HEADER_BYTES + this.#expected) {
      throw fail('SIGNER_FRAME_INVALID', 'octets en trop après le message (une seule requête par connexion)');
    }
    this.#done = true;
    // Une seule copie, quand le message est complet.
    const data = Buffer.concat(this.#chunks);
    try {
      return JSON.parse(data.subarray(HEADER_BYTES).toString('utf8')) as unknown;
    } catch {
      throw fail('SIGNER_FRAME_INVALID', 'message JSON invalide');
    }
  }
}

export function parseRequest(message: unknown): SignerRequest {
  const op = typeof message === 'object' && message !== null ? (message as { op?: unknown }).op : undefined;
  if (typeof op === 'string' && (!OPERATIONS.includes(op) || !IMPLEMENTED.has(op))) {
    throw fail('SIGNER_UNKNOWN_OPERATION', `opération non prise en charge : ${op.slice(0, 32)}`);
  }
  const result = requestSchema.safeParse(message);
  if (!result.success) throw fail('SIGNER_REQUEST_INVALID', 'requête mal formée');
  return result.data;
}

export function parseResponse(message: unknown): SignerResponse {
  const result = responseSchema.safeParse(message);
  if (!result.success) throw fail('SIGNER_RESPONSE_INVALID', 'réponse du signataire mal formée');
  return result.data;
}
