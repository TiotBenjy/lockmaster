import { LockmasterError } from '#domain/errors.js';

// Cookies de l'interface web (ADR-0004). Écrits ici plutôt que par une bibliothèque : deux cookies, dont la
// valeur est toujours un jeton de 32 octets en base64url, donc ni échappement, ni décodage, ni signature.
// Préfixe `__Host-` : le navigateur n'accepte le cookie que posé par cet hôte, en HTTPS, avec Path=/ et sans
// Domain. Ni un sous-domaine ni une page en clair ne peuvent l'imposer.

export const SESSION_COOKIE = '__Host-lockmaster_session';
/** Jeton CSRF d'avant la connexion (src/http/csrf.ts). */
export const LOGIN_CSRF_COOKIE = '__Host-lockmaster_login';

const ATTRIBUTES = 'Path=/; Secure; HttpOnly; SameSite=Strict';
/** 32 octets en base64url sans remplissage (src/infra/crypto/tokens.ts). */
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

/** En-tête Set-Cookie d'un jeton ; sans Max-Age, le navigateur l'oublie à sa fermeture. */
export function tokenCookie(name: string, token: string): string {
  if (!TOKEN.test(token)) throw new LockmasterError('COOKIE_INVALID', 'valeur de cookie refusée');
  return `${name}=${token}; ${ATTRIBUTES}`;
}

export function expiredCookie(name: string): string {
  return `${name}=; ${ATTRIBUTES}; Max-Age=0`;
}

/** Jeton porté par ce cookie ; undefined s'il est absent, mal formé ou présent plusieurs fois (ambigu). */
export function readTokenCookie(cookieHeader: string | undefined, name: string): string | undefined {
  if (cookieHeader === undefined) return undefined;
  const prefix = `${name}=`;
  const matches = cookieHeader
    .split(';')
    .map((pair) => pair.trim())
    .filter((pair) => pair.startsWith(prefix));
  const [match] = matches;
  if (match === undefined || matches.length > 1) return undefined;
  const value = match.slice(prefix.length);
  return TOKEN.test(value) ? value : undefined;
}
