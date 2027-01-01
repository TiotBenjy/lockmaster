// Mots de passe admis pour un compte local, quel que soit le chemin (init, CLI, API, interface) : la longueur
// compte en caractères, pas en octets. Aucun message ne cite le mot de passe.

export const MIN_PASSWORD_LENGTH = 12;
/** Longueur brute maximale acceptée par PasswordHasher (src/infra/crypto/password.ts). */
export const MAX_PASSWORD_LENGTH = 1024;

export type PasswordProblem = 'too_long' | 'control_character' | 'too_short';

/** Défaut du mot de passe, ou null s'il est admis. */
export function passwordProblem(password: string): PasswordProblem | null {
  if (password.length > MAX_PASSWORD_LENGTH) return 'too_long';
  if (/\p{Cc}/u.test(password)) return 'control_character';
  if ([...password].length < MIN_PASSWORD_LENGTH) return 'too_short';
  return null;
}
