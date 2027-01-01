import type { SessionTable } from '../schema.js';

// Types de l'accès aux sessions (docs/05 session). Le code est dans sessions.ts.

export type MfaMethod = NonNullable<SessionTable['mfa_method']>;

export interface NewSession {
  /** SHA-256 de l'identifiant de session : seule forme stockée (invariant 6). */
  idHash: string;
  userId: string;
  /** SHA-256 du jeton CSRF de la session. */
  csrfHash: string;
  /** Second facteur déjà validé, ou null : la session attend la MFA si le compte y est soumis. */
  mfaMethod: MfaMethod | null;
  createdAt: number;
  expiresAt: number;
  ip: string | null;
  userAgent: string | null;
}

/** Session et état de son compte, relus à chaque requête. */
export interface StoredSession {
  idHash: string;
  csrfHash: string;
  mfaPassed: boolean;
  lastSeenAt: number;
  expiresAt: number;
  userId: string;
  authSource: 'local' | 'directory';
  disabled: boolean;
  totpEnabled: boolean;
}

/** Session telle que la voit son titulaire : `id` est l'empreinte stockée, qui n'ouvre rien. */
export interface SessionSummary {
  id: string;
  createdAt: number;
  lastSeenAt: number;
  expiresAt: number;
  ip: string | null;
  userAgent: string | null;
  mfaPassed: boolean;
}

/** Une session est vivante si elle expire après `now` et a servi après `idleSince`. */
export interface SessionLiveness {
  now: number;
  idleSince: number;
}
