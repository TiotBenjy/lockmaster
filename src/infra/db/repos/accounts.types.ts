import type { AccountTable } from '../schema.js';

// Types des accès aux comptes. Le code est dans accounts.ts.

/** Ce que la connexion lit d'un compte. */
export interface LoginAccount {
  id: string;
  authSource: AccountTable['auth_source'];
  passwordHash: string | null;
  totpEnabled: boolean;
  disabled: boolean;
  failedLogins: number;
  lockedUntil: number | null;
}

/** Compte vu de l'administration ; l'empreinte du mot de passe n'en sort pas (voir AccountSecurityState). */
export interface AccountRecord {
  id: string;
  username: string;
  displayName: string;
  email: string;
  authSource: AccountTable['auth_source'];
  disabled: boolean;
  totpEnabled: boolean;
  lockedUntil: number | null;
  createdAt: number;
  lastLoginAt: number | null;
  elevatedAt: number | null;
}

/** Ce qui décide de qui contrôle un compte : sert à détecter un changement, jamais affiché ni journalisé. */
export type AccountSecurityState = Pick<LoginAccount, 'id' | 'passwordHash' | 'disabled' | 'authSource'> &
  Pick<AccountRecord, 'username' | 'email'>;

/** Tranche par identifiant croissant : comptes d'identifiant supérieur à `after`. */
export interface AccountPage {
  after: string | undefined;
  limit: number;
}

/** État du verrouillage d'un compte. */
export type LoginCounter = Pick<LoginAccount, 'failedLogins' | 'lockedUntil'>;
