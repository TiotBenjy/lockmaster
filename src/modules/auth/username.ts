// Nom de connexion : lettres ASCII, chiffres, `.`, `_`, `-`, au plus 64 caractères, initiale alphanumérique.
const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function isUsername(text: string): boolean {
  return USERNAME.test(text);
}
