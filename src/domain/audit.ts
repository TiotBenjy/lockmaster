import { createHash } from 'node:crypto';
import { canonicalJson } from './canonical-json.js';
import { LockmasterError } from './errors.js';
import { isId } from './id.js';

// Audit chaîné de l'application (docs/05 audit_event, invariant 9, SEC-21) : règles pures, partagées par
// l'enregistrement, la vérification et tout tiers qui recalcule la chaîne depuis l'export.
// hash = SHA-256(prev_hash || "\n" || JSON du tableau [seq, at, actor, ip, action, target, details]), où
// `details` est le texte JSON canonique stocké en base (clés triées) : même forme que le journal de
// signatures du signataire (src/signer/journal.ts). Dans une valeur de `details` (un nom de clé doit être
// bien formé), JSON.stringify (ES2019 et suivants) échappe un demi-caractère isolé en `\udXXX` (ASCII) et
// laisse les autres caractères en UTF-8 : le texte stocké reste UTF-8 valide et se relit à l'identique.
// Le point de contrôle signé porte le JSON canonique de {seq, hash, at}, exactement le contenu que le
// signataire signe (demande `audit-checkpoint`).

export const AUDIT_GENESIS = '0'.repeat(64);

/** Événement à enregistrer : `at` vient de l'horloge de l'application, jamais d'un client. */
export interface AuditEventInput {
  at: number;
  /** `system`, `cli:<utilisateur système>`, `token:<ULID du jeton>` ou ULID d'un compte. */
  actor: string;
  ip: string | null;
  /** `domaine.verbe`, par exemple `package.upload`, `key.rotate`. */
  action: string;
  target: string | null;
  /** Objet JSON simple, sans clé dont le nom évoque un secret ni chaîne portant un jeton d'API. */
  details: Record<string, unknown>;
}

/** Ligne telle que hachée : `details` est le texte canonique stocké en base. */
export interface AuditHashInput {
  prevHash: string;
  seq: number;
  at: number;
  actor: string;
  ip: string | null;
  action: string;
  target: string | null;
  details: string;
}

export interface CheckpointFields {
  seq: number;
  hash: string;
  at: number;
}

export interface CheckpointPolicy {
  /** Point de contrôle après ce nombre d'entrées non couvertes. */
  everyEvents: number;
  /** ... ou après ce délai depuis le dernier point de contrôle (ms). */
  everyMs: number;
}

const MAX_DETAILS_DEPTH = 8;
const MAX_DETAILS_BYTES = 16 * 1024;
const MAX_TARGET_LENGTH = 256;
// Noms de clés refusés dans `details`, après normalisation NFKC (pleine chasse...). Mots longs : cherchés
// n'importe où dans le nom privé de ses séparateurs (`_`, `-`, `.`, espaces), donc `pass_word`,
// `master-key` ou `sessionid` sont refusés, et aussi, à tort mais sans risque, `sessionCount`,
// `cookieless` ou `possession` (renommer la clé). Mots courts (otp, totp, seed, pwd) : seulement comme mot
// isolé, le nom étant découpé aux changements de casse (`apiPwd`, `MFAOtp`), aux séparateurs et aux
// chiffres, pour ne pas refuser `rootPath` ni `footprint`. Les identifiants listés à part désignent un
// secret sans le contenir ; leur valeur reste soumise au refus des jetons d'API.
const SECRET_KEY =
  /passw|passphrase|secret|token|private|credential|recovery|htpasswd|apikey|masterkey|session|cookie|csrf|authorization|bearer/i;
const SECRET_WORDS = new Set(['otp', 'totp', 'seed', 'pwd']);
const SECRET_KEY_EXCEPTIONS = new Set(['tokenId', 'token_id', 'keyId', 'key_id']);
// Préfixe des jetons d'API (src/crypto/tokens.ts) : refusé partout dans une chaîne de `details` ou dans
// `target`, même derrière un nom de clé accepté.
const API_TOKEN = 'lkm_';
// Valeurs : les caractères de contrôle autres que tabulation et fins de ligne (DEL, C1, échappements de
// terminal) et les caractères de format, invisibles ou trompeurs une fois le JSON relu et affiché.
const VALUE_FORBIDDEN = /[\p{Cf}[\p{Cc}--[\t\n\r]]]/v;
const ACTION = /^[a-z]+(\.[a-z_-]+)+$/;
const MAX_ACTION_LENGTH = 64;
const CLI_USER = /^cli:[a-z_][a-z0-9_-]{0,31}$/;
// Adresse IPv4 ou IPv6 textuelle (forme seulement : elle vient de la socket, jamais d'un en-tête libre).
const IP = /^[0-9A-Fa-f.:]{2,45}$/;
// Caractères de contrôle et de format (U+202E, U+200B...) : invisibles ou trompeurs à l'affichage.
const CONTROL_OR_FORMAT = /[\p{Cc}\p{Cf}]/u;
const SHA256 = /^[0-9a-f]{64}$/;

const detailsInvalid = (reason: string) => new LockmasterError('AUDIT_DETAILS_INVALID', `détails d'audit : ${reason}`);
const eventInvalid = (reason: string) => new LockmasterError('AUDIT_EVENT_INVALID', `événement d'audit : ${reason}`);

/**
 * Texte stockable tel quel : UTF-16 bien formé (SQLite remplacerait un demi-caractère isolé par U+FFFD,
 * et le hachage relu ne se recalculerait plus), sans caractère de contrôle ni de format.
 */
const plainText = (text: string) => text.isWellFormed() && !CONTROL_OR_FORMAT.test(text);

function secretKey(key: string): boolean {
  if (SECRET_KEY_EXCEPTIONS.has(key)) return false;
  const normalized = key.normalize('NFKC');
  const words = normalized
    .replace(/([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])/g, '$1$3 $2$4')
    .toLowerCase()
    .split(/[^a-z]+/);
  return SECRET_KEY.test(normalized.replace(/[\s_.-]+/g, '')) || words.some((word) => SECRET_WORDS.has(word));
}

/** Rejette tout texte de `details` portant un jeton d'API ; `what` décrit le texte sans le recopier. */
function rejectApiToken(text: string, what: string): void {
  if (text.includes(API_TOKEN)) throw detailsInvalid(`${what} refusé (jeton d'API)`);
}

/**
 * Parcours de `details` : noms de clés sans caractère de contrôle ni de format, bien formés, sans nom de
 * secret ; chaînes sans caractère de format ni de contrôle invisible ; aucun jeton d'API nulle part.
 */
function rejectUnsafeDetails(value: unknown): void {
  if (typeof value === 'string') {
    if (VALUE_FORBIDDEN.test(value)) throw detailsInvalid('valeur avec un caractère de contrôle ou de format');
    rejectApiToken(value, 'valeur');
  } else if (Array.isArray(value)) {
    for (const item of value) rejectUnsafeDetails(item);
  } else if (typeof value === 'object' && value !== null) {
    for (const [key, item] of Object.entries(value)) {
      if (!plainText(key)) throw detailsInvalid('nom de clé mal formé, de contrôle ou de format');
      rejectApiToken(key, 'nom de clé');
      if (secretKey(key)) throw detailsInvalid(`clé « ${key} » refusée (nom de secret)`);
      rejectUnsafeDetails(item);
    }
  }
}

/**
 * Détails en JSON canonique : objet simple, profondeur au plus 8, au plus 16 Kio. Les clés dont le nom
 * évoque un secret et les chaînes qui portent un jeton d'API sont refusées à tous les niveaux (défense en
 * profondeur, invariant 6), comme les caractères invisibles ou trompeurs. Un demi-caractère isolé reste
 * accepté dans une valeur (échappé en ASCII), jamais dans un nom de clé.
 */
export function canonicalDetails(value: unknown): string {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw detailsInvalid('objet attendu');
  let text: string;
  try {
    text = canonicalJson(value, MAX_DETAILS_DEPTH);
  } catch (error) {
    throw detailsInvalid((error as Error).message);
  }
  // La profondeur est déjà bornée : ce parcours récursif ne peut pas déborder la pile.
  rejectUnsafeDetails(value);
  if (Buffer.byteLength(text, 'utf8') > MAX_DETAILS_BYTES) throw detailsInvalid('plus de 16 Kio');
  return text;
}

function actorValid(actor: string): boolean {
  if (actor === 'system' || CLI_USER.test(actor)) return true;
  if (actor.startsWith('token:')) return isId(actor.slice('token:'.length));
  return isId(actor);
}

/** Valide un événement ; rend ses détails canoniques (tels qu'ils seront stockés et hachés). */
export function validateAuditEvent(event: AuditEventInput): string {
  const texts = [event.actor, event.action, event.ip ?? '', event.target ?? ''];
  if (!texts.every(plainText)) throw eventInvalid('texte mal formé, de contrôle ou de format');
  if (!Number.isSafeInteger(event.at) || event.at < 0) throw eventInvalid('horodatage invalide');
  if (!actorValid(event.actor)) throw eventInvalid('acteur invalide');
  if (event.action.length > MAX_ACTION_LENGTH || !ACTION.test(event.action)) throw eventInvalid('action invalide');
  if (event.ip !== null && !IP.test(event.ip)) throw eventInvalid('adresse IP invalide');
  if (event.target !== null && (event.target.length > MAX_TARGET_LENGTH || event.target.includes(API_TOKEN))) {
    throw eventInvalid('cible invalide');
  }
  return canonicalDetails(event.details);
}

export function auditHash(row: AuditHashInput): string {
  const fields = [row.seq, row.at, row.actor, row.ip, row.action, row.target, row.details];
  return createHash('sha256')
    .update(`${row.prevHash}\n${JSON.stringify(fields)}`, 'utf8')
    .digest('hex');
}

/**
 * Octets signés pour un point de contrôle : JSON canonique de {seq, hash, at}, avec les bornes du schéma
 * de la demande `audit-checkpoint` du signataire (src/domain/signer-protocol.ts).
 */
export function checkpointPayload(checkpoint: CheckpointFields): string {
  const { seq, hash, at } = checkpoint;
  if (!Number.isSafeInteger(seq) || seq < 1 || !SHA256.test(hash) || !Number.isSafeInteger(at) || at < 0) {
    throw new LockmasterError('AUDIT_CHECKPOINT_INVALID', 'point de contrôle mal formé');
  }
  return canonicalJson({ seq, hash, at }, 1);
}

/**
 * Vrai si un point de contrôle est dû : des entrées ne sont pas encore couvertes et, soit aucun point
 * de contrôle n'existe (le premier est pris dès la première entrée), soit `everyEvents` entrées se sont
 * accumulées, soit `everyMs` s'est écoulé depuis le dernier.
 */
export function checkpointDue(
  head: { seq: number } | null,
  last: { seq: number; at: number } | null,
  now: number,
  policy: CheckpointPolicy,
): boolean {
  const positive = (value: number) => Number.isFinite(value) && value > 0;
  if (!positive(policy.everyEvents) || !positive(policy.everyMs)) {
    throw new LockmasterError('AUDIT_CHECKPOINT_POLICY', 'fréquence des points de contrôle invalide');
  }
  if (head === null || head.seq <= (last?.seq ?? 0)) return false;
  if (last === null) return true;
  return head.seq - last.seq >= policy.everyEvents || now - last.at >= policy.everyMs;
}
