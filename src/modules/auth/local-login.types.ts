import type { PasswordHasher } from '#crypto/password.js';
import type { Db } from '#db/connection.js';
import type { Clock } from '#domain/ports.js';
import type { LoginFailureDeps } from './login-failures.types.js';
import type { NewSessionInput, SessionPolicy } from './sessions.types.js';

// Types de la connexion par mot de passe local (docs/02 §3.4). Le code est dans local-login.ts.

export interface LocalLoginDeps extends LoginFailureDeps {
  db: Db;
  clock: Clock;
  passwords: Pick<PasswordHasher, 'hash' | 'verify' | 'verifyDummy'>;
  sessions: SessionPolicy;
  /** auth.directory.disable_local_login. */
  localLoginDisabled: boolean;
}

export interface LoginAttempt extends Pick<NewSessionInput, 'ip' | 'userAgent'> {
  username: string;
  password: string;
  /** En-tête Cookie reçu : la session qu'il porte est remplacée. */
  cookieHeader: string | undefined;
  /** Client parti : l'essai quitte la file d'attente. Une fois commencé, son calcul va à son terme. */
  signal?: AbortSignal;
}

/** Un refus ne dit jamais pourquoi : le motif n'est que dans l'audit. */
export type LoginOutcome =
  | { accepted: false }
  | {
      accepted: true;
      /** Valeur du cookie de session. */
      sessionToken: string;
      mfaPending: boolean;
    };

/** Ce dont la route de connexion a besoin. */
export interface LoginService {
  /**
   * Lève PASSWORD_HASHER_BUSY si trop de vérifications sont en cours (SEC-22), PASSWORD_ABORTED si le client est
   * parti avant que la sienne commence. Dans les deux cas, rien n'a été vérifié ni compté.
   */
  login(attempt: LoginAttempt): Promise<LoginOutcome>;
}
