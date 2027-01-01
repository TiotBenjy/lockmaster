import { LockmasterError } from './errors.js';
import type { InternalPath } from './internal-path.types.js';

// Lien, action de formulaire ou redirection vers une page de l'application. Un navigateur lit `//hote` et
// `/\hote` comme une autre origine, et retire tabulations et sauts de ligne avant d'analyser l'URL.

/**
 * Un `/` qui n'est pas suivi de `/`, puis de l'ASCII visible sans barre oblique inverse : ni caractère de
 * contrôle ni espace. Un caractère accentué s'écrit encodé, comme dans l'en-tête HX-Redirect.
 */
const INTERNAL_PATH = /^\/(?!\/)[\x21-\x5b\x5d-\x7e]*$/;

/**
 * Segment `.` ou `..`, point encodé ou non, avant la requête et le fragment. L'analyse d'URL les résout :
 * `/..//hote` y devient `//hote`, qui désigne une autre origine si le résultat est réutilisé comme lien.
 */
const DOT_SEGMENT = /^[^?#]*\/(?:\.|%2e){1,2}(?:[/?#]|$)/i;

/** `unknown` : un paramètre répété arrive en tableau, que `RegExp.test` convertirait en chaîne. */
function isInternalPath(value: unknown): value is InternalPath {
  if (typeof value !== 'string') return false;
  return INTERNAL_PATH.test(value) && !DOT_SEGMENT.test(value);
}

/** Valeur reçue (paramètre `next`) : null si ce n'est pas un chemin interne. */
export function parseInternalPath(value: unknown): InternalPath | null {
  return isInternalPath(value) ? value : null;
}

/** Chemin écrit ou composé par l'application : une valeur refusée est un bug, signalé sans la recopier. */
export function internalPath(value: string): InternalPath {
  if (!isInternalPath(value)) throw new LockmasterError('INTERNAL_PATH_INVALID', 'chemin interne invalide');
  return value;
}
