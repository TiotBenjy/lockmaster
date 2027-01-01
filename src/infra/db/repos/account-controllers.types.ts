import type { AccountControllerTable } from '../schema.js';

// Types des admins qui ont pu ouvrir le compte d'un autre. Le code est dans account-controllers.ts.

/** Ce qu'un admin a choisi pour le compte : son existence et son premier mot de passe, un mot de passe, une adresse. */
export type ControlReason = Exclude<AccountControllerTable['reason'], 'reclaimed' | 'lifted'>;

/** Admin contrôleur d'un compte, tant que l'hôte ne l'a pas levé. */
export interface AccountController {
  adminId: string;
  username: string;
  reason: ControlReason;
  /** Dernière fois pour ce motif. */
  at: number;
}

export type ControlEvent = Pick<AccountControllerTable, 'reason' | 'at'> & { seq: number };
