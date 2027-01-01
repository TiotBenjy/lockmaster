import type { PermissionCheck } from './api-access.types.js';

// Types du contrôle d'accès de l'interface web (docs/02 §3.4 et §3.5, invariant 7) : les routes hors
// /api/v1. Il ne reçoit que l'en-tête Cookie : un jeton Bearer ne peut pas y ouvrir de session.

/** Appelant authentifié par une session de l'interface web. */
export interface WebPrincipal {
  kind: 'session';
  userId: string;
}

/** Ce dont la couche HTTP a besoin pour autoriser une requête de l'interface web. */
export interface WebAccess extends PermissionCheck<WebPrincipal> {
  /** Appelant authentifié par l'en-tête Cookie, ou null. */
  authenticate(cookieHeader: string | undefined): WebPrincipal | null;
}
