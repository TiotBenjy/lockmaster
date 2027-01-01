import type { AuditRecorder } from '#audit/types.js';
import type { NewSession, StoredSession } from '#db/repos/sessions.types.js';
import type { Clock } from '#domain/ports.js';

// Types des sessions de l'interface web (docs/02 §3.4). Le code est dans sessions.ts.

export type { SessionSummary } from '#db/repos/sessions.types.js';

export interface SessionPolicy {
  /** security.session_idle_timeout, en millisecondes. */
  idleTimeoutMs: number;
  /** security.session_max_lifetime, en millisecondes. */
  maxLifetimeMs: number;
}

/** `ip` et `userAgent` viennent du client : openSession les neutralise. */
export type NewSessionInput = Pick<NewSession, 'userId' | 'mfaMethod' | 'ip' | 'userAgent'>;

export interface OpenedSession {
  /** Identifiant public : l'empreinte stockée, qui n'ouvre rien. */
  id: string;
  /** Valeur du cookie de session, remise une seule fois. */
  token: string;
}

/** Session vivante d'un compte actif. */
export interface LiveSession
  extends Pick<StoredSession, 'userId' | 'authSource' | 'totpEnabled' | 'mfaPassed'>,
    Pick<OpenedSession, 'id'> {
  /** Jeton à placer dans les formulaires de la session, dérivé du cookie et jamais stocké. */
  csrfToken: string;
}

export type SessionRef = Pick<LiveSession, 'id' | 'userId'>;

/** Auteur d'une déconnexion ou d'une révocation, toujours auditée. */
export interface SessionAdministration {
  recorder: AuditRecorder;
  clock: Clock;
  actor: string;
  ip: string | null;
}

export type RevocationReason =
  | 'requested'
  | 'password_change'
  | 'role_change'
  | 'account_disabled'
  /** Session portée par le navigateur au moment d'une nouvelle connexion. */
  | 'replaced';
