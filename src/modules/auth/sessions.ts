import { deriveToken, generateSecretToken, hashToken, tokenHashesEqual } from '#crypto/tokens.js';
import type { Db } from '#db/connection.js';
import {
  deleteAccountSessions,
  deleteSession,
  findSession,
  insertSession,
  listAccountSessions,
  touchSession,
} from '#db/repos/sessions.js';
import type { SessionLiveness, StoredSession } from '#db/repos/sessions.types.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { recordedAddress } from '#net/client-address.js';
import { readTokenCookie, SESSION_COOKIE } from './cookies.js';
import type {
  LiveSession,
  NewSessionInput,
  OpenedSession,
  RevocationReason,
  SessionAdministration,
  SessionPolicy,
  SessionRef,
  SessionSummary,
} from './sessions.types.js';

// Sessions de l'interface web (docs/02 §3.4, ADR-0004) : 32 octets aléatoires dans un cookie `__Host-`, stockés
// en SHA-256 ; expiration d'inactivité et absolue. Le compte est relu en base à chaque requête (A2).
// Le jeton CSRF est dérivé de l'identifiant de session : il se recalcule à chaque requête et la base n'en garde
// que l'empreinte. Une copie de la base ne donne donc ni session ni jeton CSRF (invariant 6).

const CSRF_PURPOSE = 'lockmaster-session-csrf';
const TOUCH_INTERVAL_MS = 60_000;
const MAX_USER_AGENT_LENGTH = 256;
const NOT_PRINTABLE_ASCII = /[^\x20-\x7e]/g;

function neutralUserAgent(userAgent: string | null): string | null {
  if (userAgent === null) return null;
  return userAgent.replace(NOT_PRINTABLE_ASCII, '?').slice(0, MAX_USER_AGENT_LENGTH);
}

function livenessAt(now: number, policy: SessionPolicy): SessionLiveness {
  return { now, idleSince: now - policy.idleTimeoutMs };
}

/** Ouvre une session dans la transaction `t`, avec un identifiant toujours neuf ; l'appelant écrit l'audit. */
export function openSession(t: Tx, policy: SessionPolicy, input: NewSessionInput, now: number): OpenedSession {
  const { token, hash } = generateSecretToken();
  insertSession(t, {
    idHash: hash,
    userId: input.userId,
    csrfHash: hashToken(deriveToken(token, CSRF_PURPOSE)),
    mfaMethod: input.mfaMethod,
    createdAt: now,
    expiresAt: now + policy.maxLifetimeMs,
    ip: recordedAddress(input.ip),
    userAgent: neutralUserAgent(input.userAgent),
  });
  return { id: hash, token };
}

function isUsable(session: StoredSession, { now, idleSince }: SessionLiveness): boolean {
  if (session.disabled) return false;
  return session.expiresAt > now && session.lastSeenAt > idleSince;
}

/** Au plus une écriture par minute et par session, ou plus souvent si l'inactivité permise est très courte. */
function isLastSeenStale(session: StoredSession, policy: SessionPolicy, now: number): boolean {
  const interval = Math.min(TOUCH_INTERVAL_MS, policy.idleTimeoutMs / 2);
  return now - session.lastSeenAt >= interval;
}

/**
 * Session vivante désignée par l'en-tête Cookie, ou null. Ne lève jamais pour une valeur fournie par le
 * client : toute anomalie vaut absence d'identifiants (401).
 */
export function authenticateSession(
  db: Db,
  cookieHeader: string | undefined,
  policy: SessionPolicy,
  now: number,
): LiveSession | null {
  const token = readTokenCookie(cookieHeader, SESSION_COOKIE);
  if (token === undefined) return null;
  const hash = hashToken(token);
  const session = findSession(db, hash);
  if (session === undefined || !tokenHashesEqual(session.idHash, hash)) return null;
  if (!isUsable(session, livenessAt(now, policy))) return null;

  const csrfToken = deriveToken(token, CSRF_PURPOSE);
  if (!tokenHashesEqual(session.csrfHash, hashToken(csrfToken))) return null;

  if (isLastSeenStale(session, policy, now)) touchSession(db, hash, now);
  const { userId, authSource, totpEnabled, mfaPassed } = session;
  return { id: hash, userId, authSource, totpEnabled, mfaPassed, csrfToken };
}

/**
 * Relit en base une session déjà authentifiée, désignée par son identifiant public ; null si elle a été fermée,
 * a expiré, appartient à un autre compte, ou si son compte est désactivé. Pour les actions qui exigent une session
 * encore valable dans leur propre transaction (SEC-08, SEC-18).
 */
export function reloadSession(db: Db, ref: SessionRef, policy: SessionPolicy, now: number): StoredSession | null {
  const session = findSession(db, ref.id);
  if (session === undefined || session.userId !== ref.userId) return null;
  return isUsable(session, livenessAt(now, policy)) ? session : null;
}

/** Sessions vivantes d'un compte, pour son titulaire ou l'administration des comptes. */
export function listSessions(db: Db, userId: string, policy: SessionPolicy, now: number): SessionSummary[] {
  return listAccountSessions(db, userId, livenessAt(now, policy));
}

function recordRevocation(
  t: Tx,
  deps: SessionAdministration,
  revocation: { userId: string; reason: RevocationReason; count: number },
): void {
  const { userId, reason, count } = revocation;
  deps.recorder.record(t, {
    at: deps.clock.now().getTime(),
    actor: deps.actor,
    ip: recordedAddress(deps.ip),
    action: 'session.revoke',
    target: userId,
    details: { reason, count },
  });
}

/** Ferme la session courante, avec son entrée d'audit ; sans effet si elle vient d'être révoquée. */
export function logout(t: Tx, deps: SessionAdministration, session: SessionRef): void {
  if (!deleteSession(t, session)) return;
  deps.recorder.record(t, {
    at: deps.clock.now().getTime(),
    actor: deps.actor,
    ip: recordedAddress(deps.ip),
    action: 'session.logout',
    target: session.userId,
    details: {},
  });
}

/** Révoque une session de ce compte ; SESSION_NOT_FOUND si elle n'existe pas ou appartient à un autre. */
export function revokeSession(
  t: Tx,
  deps: SessionAdministration,
  session: SessionRef,
  reason: RevocationReason = 'requested',
): void {
  if (!deleteSession(t, session)) throw new LockmasterError('SESSION_NOT_FOUND', 'session inconnue pour ce compte');
  recordRevocation(t, deps, { userId: session.userId, reason, count: 1 });
}

/**
 * Révoque toutes les sessions d'un compte et rend leur nombre. À appeler dans la transaction du changement de
 * mot de passe, de rôle (pour chaque membre du groupe modifié) ou de la désactivation (A2).
 */
export function revokeAccountSessions(
  t: Tx,
  deps: SessionAdministration,
  revocation: { userId: string; reason: RevocationReason },
): number {
  const count = deleteAccountSessions(t, revocation.userId);
  if (count > 0) recordRevocation(t, deps, { ...revocation, count });
  return count;
}
