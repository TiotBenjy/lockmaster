import type { Db } from '#db/connection.js';
import type { SessionAdministration, SessionRef } from './sessions.types.js';

// Types du service de sessions offert aux routes. Le code est dans session-service.ts.

export interface SessionServiceDeps extends Pick<SessionAdministration, 'recorder' | 'clock'> {
  db: Db;
}

/** Actions d'un compte sur ses propres sessions. */
export interface SessionService {
  /** Ferme la session courante ; `ip` est l'adresse du client, neutralisée avant l'audit. */
  logout(session: SessionRef, ip: string): void;
}
