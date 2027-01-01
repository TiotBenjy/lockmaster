import type { Db } from '#db/connection.js';
import type { Role } from '#db/schema.js';
import type { Clock } from '#domain/ports.js';
import type { PermissionCheck } from './api-access.types.js';
import type { SessionPolicy } from './sessions.types.js';

// Types du contrôle d'accès de l'interface web (docs/02 §3.4 et §3.5, invariant 7) : les routes hors
// /api/v1. Il ne reçoit que l'en-tête Cookie : un jeton Bearer ne peut pas y ouvrir de session.
// Le code est dans web-access.ts.

export interface WebAccessOptions {
  db: Db;
  clock: Clock;
  sessions: SessionPolicy;
  /** security.mfa_required_roles : s'ajoute à admin et maintainer, toujours soumis au second facteur. */
  mfaRequiredRoles: readonly Role[];
}

/** Appelant authentifié par une session de l'interface web. */
export interface WebPrincipal {
  kind: 'session';
  userId: string;
  /** Identifiant public de la session (empreinte), pour la déconnexion et la liste des sessions. */
  sessionId: string;
  /** Jeton à placer dans chaque formulaire (`_csrf`) ou en-tête `X-CSRF-Token` ; jamais journalisé. */
  csrfToken: string;
  /** Second facteur exigé et pas encore validé : aucune permission n'est accordée (SEC-10). */
  mfaPending: boolean;
  /** Compte local d'un groupe à rôle admin ou maintainer : bandeau « connexion de secours » (ADR-0010 §4). */
  emergencyAccess: boolean;
}

/** Ce dont la couche HTTP a besoin pour autoriser une requête de l'interface web. */
export interface WebAccess extends PermissionCheck<WebPrincipal> {
  /** Appelant authentifié par l'en-tête Cookie, ou null. */
  authenticate(cookieHeader: string | undefined): WebPrincipal | null;
}
