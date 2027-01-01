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
// `master-key`, `priv_key` ou `sessionid` sont refusés, et aussi, à tort mais sans risque, `sessionCount`,
// `cookieless` ou `possession` (renommer la clé). Mots courts (otp, totp, seed, pwd, pass) : seulement
// comme mot isolé, le nom étant découpé aux changements de casse (`apiPwd`, `MFAOtp`, `dbPass`), aux
// séparateurs et aux chiffres, pour ne pas refuser `rootPath`, `footprint`, `passage` ni `bypass`. Les
// identifiants listés à part désignent un secret sans le contenir ; leur valeur reste contrôlée.
const SECRET_KEY =
  /passw|passphrase|secret|token|private|privkey|credential|recovery|htpasswd|apikey|masterkey|session|cookie|csrf|authorization|bearer|otpauth/i;
const SECRET_WORDS = new Set(['otp', 'totp', 'seed', 'pwd', 'pass']);
const SECRET_KEY_EXCEPTIONS = new Set(['tokenId', 'token_id', 'keyId', 'key_id']);
// Secrets reconnaissables à leur forme, refusés dans toute chaîne de `details` (nom de clé ou valeur, même
// derrière un nom accepté) et dans `target` : jeton d'API (préfixe `lkm_`, src/infra/crypto/tokens.ts), URI
// d'inscription TOTP, clé privée PEM ou OpenPGP armurée.
const SECRET_VALUE = /lkm_|otpauth:|-----BEGIN [A-Z0-9 ]*PRIVATE KEY/i;
// Caractères invisibles ou trompeurs une fois le texte relu et affiché : contrôle, format, ignorables par
// défaut (U+034F, sélecteurs de variante, U+3164...) et séparateurs de ligne et de paragraphe (U+2028 et
// U+2029, laissés tels quels par JSON.stringify, coupent une ligne JSONL chez certains lecteurs).
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}]/u;
// Valeurs : mêmes caractères, sauf tabulation et fins de ligne, qu'échappe JSON.stringify.
const VALUE_FORBIDDEN = /[\p{Cf}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}[\p{Cc}--[\t\n\r]]]/v;
const ACTION = /^[a-z]+(\.[a-z_-]+)+$/;
const MAX_ACTION_LENGTH = 64;
const CLI_USER = /^cli:[a-z_][a-z0-9_-]{0,31}$/;
// Adresse IPv4 ou IPv6 textuelle (forme seulement : elle vient de la socket, jamais d'un en-tête libre).
const IP = /^[0-9A-Fa-f.:]{2,45}$/;
const SHA256 = /^[0-9a-f]{64}$/;

const detailsInvalid = (reason: string) => new LockmasterError('AUDIT_DETAILS_INVALID', `détails d'audit : ${reason}`);
const eventInvalid = (reason: string) => new LockmasterError('AUDIT_EVENT_INVALID', `événement d'audit : ${reason}`);

/**
 * Texte stockable tel quel : UTF-16 bien formé (SQLite remplacerait un demi-caractère isolé par U+FFFD,
 * et le hachage relu ne se recalculerait plus), sans caractère invisible (`INVISIBLE`).
 */
const plainText = (text: string) => text.isWellFormed() && !INVISIBLE.test(text);

function secretKey(key: string): boolean {
  if (SECRET_KEY_EXCEPTIONS.has(key)) return false;
  const normalized = key.normalize('NFKC');
  const words = normalized
    .replace(/([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])/g, '$1$3 $2$4')
    .toLowerCase()
    .split(/[^a-z]+/);
  return SECRET_KEY.test(normalized.replace(/[\s_.-]+/g, '')) || words.some((word) => SECRET_WORDS.has(word));
}

/**
 * Parcours du texte canonique relu (et non de l'objet reçu, dont un accesseur pourrait changer entre deux
 * lectures) : noms de clés bien formés, sans caractère invisible ni nom de secret ; chaînes sans caractère
 * invisible ; aucun secret reconnaissable nulle part. Le message donne le niveau, jamais le nom refusé.
 */
function rejectUnsafeDetails(value: unknown, depth: number): void {
  if (typeof value === 'string') {
    if (VALUE_FORBIDDEN.test(value)) throw detailsInvalid(`valeur avec un caractère invisible (niveau ${depth})`);
    if (SECRET_VALUE.test(value)) throw detailsInvalid(`valeur en forme de secret (niveau ${depth})`);
  } else if (Array.isArray(value)) {
    for (const item of value) rejectUnsafeDetails(item, depth + 1);
  } else if (typeof value === 'object' && value !== null) {
    for (const [key, item] of Object.entries(value)) {
      if (!plainText(key)) throw detailsInvalid(`nom de clé mal formé ou invisible (niveau ${depth})`);
      if (SECRET_VALUE.test(key) || secretKey(key)) throw detailsInvalid(`nom de clé de secret (niveau ${depth})`);
      rejectUnsafeDetails(item, depth + 1);
    }
  }
}

const MAX_NEUTRAL_TEXT = 256;

/**
 * Texte fourni (nom, motif) rendu acceptable dans `details` : sans caractère invisible, sans forme de secret,
 * borné. Sans cela, `validateAuditEvent` le refuserait et annulerait l'action auditée avec lui.
 */
export function neutralAuditText(text: string): string {
  const visible = Array.from(text.toWellFormed(), (char) => (INVISIBLE.test(char) ? '?' : char));
  const bounded = visible.slice(0, MAX_NEUTRAL_TEXT).join('');
  return SECRET_VALUE.test(bounded) ? '[texte masqué]' : bounded;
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
  rejectUnsafeDetails(JSON.parse(text), 0);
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
  if (event.target !== null && (event.target.length > MAX_TARGET_LENGTH || SECRET_VALUE.test(event.target))) {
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
