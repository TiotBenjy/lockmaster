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

/** État du verrouillage d'un compte. */
export type LoginCounter = Pick<LoginAccount, 'failedLogins' | 'lockedUntil'>;
