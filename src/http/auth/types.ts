import type { LoginService } from '#auth/local-login.types.js';
import type { SessionService } from '#auth/session-service.types.js';

// Types des routes de connexion. Le code est dans routes.ts.

/** Ce que la page de connexion doit afficher. */
export interface LoginView {
  /** Valeur du champ caché `_csrf`. */
  csrfToken: string;
  /** Un essai vient d'être refusé : message unique, quel que soit le motif. */
  hasFailed: boolean;
}

export interface AuthRouteServices {
  login: LoginService;
  sessions: SessionService;
  /** security.login_rate_per_minute, par client. */
  loginRatePerMinute: number;
  /** Document HTML de la page de connexion ; sans lui, GET /login n'existe pas et un refus est en JSON. */
  renderLogin?: (view: LoginView) => string;
}
