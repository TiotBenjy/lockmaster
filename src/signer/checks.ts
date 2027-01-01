import { signApk } from '#crypto/apk-rsa.js';
import { clearsign, detachSign } from '#crypto/openpgp.js';
import { canonicalJson } from '#domain/canonical-json.js';
import { LockmasterError } from '#domain/errors.js';
import type { SignRequest } from '#domain/signer-protocol.js';
import { nameAllowed } from '#domain/signing-key.js';
import { type ApkClaims, readApkIndexArchive } from '#formats/apk/signing-input.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { type ParsedRelease, parseRelease } from '#formats/deb/release.js';
import type { KeyRecord } from './keystore.js';

// Contrôles par type de demande, avant toute signature (ADR-0009, tableau « Ce que le signataire vérifie
// avant de signer »). Chaque contrôle rend le contenu exact qui sera signé, le contexte à journaliser et
// la fonction de signature ; tout écart lève un code SIGNER_CHECK_* ou SIGNER_KEY_PURPOSE.

export interface PreparedSignature {
  content: Uint8Array;
  request: Record<string, unknown>;
  sign(privateKey: string, now: Date): Promise<Record<string, unknown>>;
  /**
   * Contrôle refait dans la transaction d'ajout au journal (après BEGIN IMMEDIATE) : un point signé
   * pendant la signature, par cette connexion ou une autre, est pris en compte.
   */
  recheck?(): void;
}

/** État du signataire lu par les contrôles, toujours dans sa propre base, jamais dans la demande. */
export interface CheckState {
  lastSignedCheckpoint(): Checkpoint | null;
}

/** Limites de la configuration du signataire ([limits] de signer.toml). */
export interface CheckLimits {
  maxClockSkewMs: number;
  maxValidUntilDays: number;
}

const DAY_MS = 86_400_000;
/** Longueur maximale d'un nom de paquet signé (au-delà, il ne tiendrait plus dans l'entrée du journal). */
const MAX_JOURNALED_NAME = 128;

const refuse = (code: string, reason: string) => new LockmasterError(code, reason);

function requireKey(key: KeyRecord, purpose: 'repo' | 'audit', kind: KeyRecord['kind'], format?: string): void {
  const matches =
    key.purpose === purpose && key.kind === kind && (format === undefined || key.identity?.repoFormat === format);
  if (!matches) throw refuse('SIGNER_KEY_PURPOSE', 'clé non prévue pour ce type de demande');
}

// Forme canonique : lignes sans blanc final ni retour chariot, aucune ligne vide, un seul saut de ligne
// final. Le texte journalisé, celui de Release.gpg et celui d'InRelease (aux fins de ligne près) coïncident.
const CANONICAL_RELEASE = /^(?:[^\s][^\r\n]*[^\s\r\n]\n|[^\s]\n| [^\r\n]*[^\s\r\n]\n)+$/;

function parsed(content: string): ParsedRelease {
  if (!CANONICAL_RELEASE.test(content)) throw refuse('SIGNER_CHECK_FORMAT', 'Release hors de sa forme canonique');
  try {
    return parseRelease(content);
  } catch {
    throw refuse('SIGNER_CHECK_FORMAT', 'Release mal formé ou contenant des champs inattendus');
  }
}

/** apt-release : Release strict, Origin/Label de l'identité, Date proche, Valid-Until borné, contexte cohérent. */
function aptRelease(
  request: Extract<SignRequest, { kind: 'apt-release' }>,
  key: KeyRecord,
  now: Date,
  limits: CheckLimits,
): PreparedSignature {
  requireKey(key, 'repo', 'openpgp', 'deb');
  const release = parsed(request.content);
  const origin = key.identity?.originLabel ?? '';
  // Label = identité suivie du canal (docs/03 §2.4, SEC-05 : unique par dépôt et par canal).
  // Contrôle nécessaire à l'épinglage SEC-02 : les clients apt désignent le dépôt par `l=<Origin> *`.
  const labelOk = release.label === `${origin} ${release.suite}`;
  const signedByOk = release.signedBy === undefined || release.signedBy.toLowerCase() === key.fingerprint;
  const contextOk = request.context.repo === key.identity?.repoName && request.context.channel === release.suite;
  if (release.origin !== origin || !labelOk || !signedByOk || !contextOk) {
    throw refuse('SIGNER_CHECK_IDENTITY', 'Origin, Label, Signed-By ou contexte étranger à la clé');
  }
  if (Math.abs(release.date.getTime() - now.getTime()) > limits.maxClockSkewMs) {
    throw refuse('SIGNER_CHECK_DATE', "Date trop éloignée de l'horloge du signataire");
  }
  const validity = release.validUntil.getTime() - release.date.getTime();
  if (validity <= 0 || validity > limits.maxValidUntilDays * DAY_MS) {
    throw refuse('SIGNER_CHECK_VALIDITY', "Valid-Until hors de l'intervalle ]Date, Date + max_valid_until_days]");
  }
  const content = new TextEncoder().encode(request.content);
  return {
    content,
    request: { ...request.context },
    sign: async (privateKey, at) => ({
      inRelease: await clearsign(privateKey, request.content, at),
      releaseGpg: await detachSign(privateKey, content, at),
    }),
  };
}

type Checkpoint = Extract<SignRequest, { kind: 'audit-checkpoint' }>['checkpoint'];

/**
 * Monotonie des points de contrôle (SEC-21) face au dernier point signé, lu dans le journal du signataire :
 * at à au plus max_clock_skew de l'horloge du signataire (comme Date d'apt-release : un point ne peut pas
 * être antidaté), seq qui recule ou même seq avec un autre hachage (chaîne réécrite) refusés, même seq et
 * même hachage acceptés (relance), at jamais antérieur à celui du dernier point signé.
 */
function requireMonotonic(checkpoint: Checkpoint, last: Checkpoint | null, now: Date, limits: CheckLimits): void {
  if (Math.abs(checkpoint.at - now.getTime()) > limits.maxClockSkewMs) {
    throw refuse('SIGNER_CHECK_DATE', "at trop éloigné de l'horloge du signataire");
  }
  if (last === null) return;
  if (checkpoint.seq < last.seq || (checkpoint.seq === last.seq && checkpoint.hash !== last.hash)) {
    throw refuse('SIGNER_CHECK_SEQUENCE', 'point de contrôle en recul ou en conflit avec le dernier signé');
  }
  if (checkpoint.at < last.at) throw refuse('SIGNER_CHECK_DATE', 'at antérieur au dernier point de contrôle signé');
}

/** audit-checkpoint : seulement le JSON canonique de {seq, hash, at}, avec la clé d'audit, sans recul. */
function auditCheckpoint(
  request: Extract<SignRequest, { kind: 'audit-checkpoint' }>,
  key: KeyRecord,
  now: Date,
  limits: CheckLimits,
  state: CheckState,
): PreparedSignature {
  requireKey(key, 'audit', 'openpgp');
  const { checkpoint } = request;
  const check = () => requireMonotonic(checkpoint, state.lastSignedCheckpoint(), now, limits);
  check();
  const payload = canonicalJson(checkpoint, 1);
  const content = new TextEncoder().encode(payload);
  return {
    content,
    request: { seq: checkpoint.seq, hash: checkpoint.hash, at: checkpoint.at },
    sign: async (privateKey, at) => ({ payload, signature: await detachSign(privateKey, content, at) }),
    recheck: check,
  };
}

/** Nom de paquet signable : conforme aux motifs liés à la clé et assez court pour le journal. */
function requireAllowedName(name: string, key: KeyRecord): void {
  if (name.length > MAX_JOURNALED_NAME || !nameAllowed(name, key.identity?.allowedNames ?? [])) {
    throw refuse('SIGNER_CHECK_NAME', 'nom de paquet hors des motifs liés à la clé');
  }
}

function rsaSignature(content: Uint8Array) {
  return async (privateKey: string) => ({ signature: signApk(privateKey, content).toString('base64') });
}

/**
 * apk-index : flux n°2 d'APKINDEX.tar.gz (DESCRIPTION puis APKINDEX), lu strictement (tar canonique,
 * src/formats/apk/signing-input.ts), dont chaque nom revendiqué (paquet, provides versionné, replaces)
 * est conforme aux motifs liés à la clé. Les paquets APK eux-mêmes ne sont pas signés (ADR-0017).
 */
async function apkIndex(
  request: Extract<SignRequest, { kind: 'apk-index' }>,
  key: KeyRecord,
  signal: AbortSignal | undefined,
): Promise<PreparedSignature> {
  requireKey(key, 'repo', 'apk-rsa', 'apk');
  if (request.context.repo !== key.identity?.repoName) throw refuse('SIGNER_CHECK_IDENTITY', 'dépôt étranger à la clé');
  const content = Buffer.from(request.content, 'base64');
  let claims: ApkClaims;
  try {
    claims = await readApkIndexArchive(content, { limits: DEFAULT_LIMITS, signal });
  } catch {
    throw refuse('SIGNER_CHECK_FORMAT', 'contenu APK mal formé ou de structure inattendue');
  }
  for (const name of claims.names) requireAllowedName(name, key);
  return { content, request: { ...request.context, packages: claims.packages.length }, sign: rsaSignature(content) };
}

export async function prepareSignature(
  request: SignRequest,
  key: KeyRecord,
  now: Date,
  limits: CheckLimits,
  state: CheckState,
  signal?: AbortSignal,
): Promise<PreparedSignature> {
  switch (request.kind) {
    case 'apt-release':
      return aptRelease(request, key, now, limits);
    case 'audit-checkpoint':
      return auditCheckpoint(request, key, now, limits, state);
    case 'apk-index':
      return apkIndex(request, key, signal);
  }
}
