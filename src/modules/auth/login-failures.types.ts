import type { AuditRecorder } from '#audit/types.js';
import type { LoginAccount, LoginCounter } from '#db/repos/accounts.types.js';
import type { Role } from '#db/schema.js';
import type { Logger } from '#log';

// Types des échecs de connexion et du verrouillage. Le code est dans login-failures.ts.

/** Motif d'un refus, pour l'audit et les journaux seulement : la réponse est la même pour tous. */
export type LoginRefusal =
  | 'unknown_account'
  | 'directory_account'
  | 'account_disabled'
  | 'account_locked'
  /** auth.directory.disable_local_login, hors membres d'un groupe de secours. */
  | 'local_login_disabled'
  | 'bad_password'
  /** Mot de passe changé pendant la vérification de l'ancien. */
  | 'account_changed';

export interface LoginFailureDeps {
  recorder: AuditRecorder;
  logger: Logger;
  /** Clé de l'empreinte des identifiants inconnus ; propre au processus, jamais stockée. */
  identifierKey: string;
  mfaRequiredRoles: readonly Role[];
  /** security.login_max_failures. */
  maxFailures: number;
  /** security.login_lockout, en millisecondes. */
  lockoutMs: number;
}

export interface LoginFailure {
  /** Compte visé, s'il existe. */
  account: (LoginCounter & Pick<LoginAccount, 'id' | 'authSource' | 'totpEnabled'>) | undefined;
  /** Identifiant saisi : peut être un mot de passe tapé au mauvais endroit, jamais enregistré tel quel. */
  username: string;
  reason: LoginRefusal;
  ip: string | null;
  now: number;
}

/** Journaux à émettre une fois la transaction validée. */
export type AfterCommit = () => void;
