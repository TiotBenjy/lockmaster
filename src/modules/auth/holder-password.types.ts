import type { PasswordHash } from '#crypto/password.js';
import type { SessionAdministration } from './sessions.types.js';

// Types du mot de passe posé par le titulaire d'un compte. Le code est dans holder-password.ts.

export type HolderPasswordDeps = Pick<SessionAdministration, 'recorder' | 'clock' | 'ip'>;

export interface HolderPassword {
  accountId: string;
  passwordHash: PasswordHash;
  /**
   * `current_password` : depuis une session, mot de passe courant vérifié. `reset_link` : lien reçu par courriel, à
   * une adresse qu'un admin a pu choisir ; il ne prouve donc pas que l'admin a perdu la main.
   */
  proof: 'current_password' | 'reset_link';
}
