import { z } from 'zod';
import { internalPath, parseInternalPath } from '#domain/internal-path.js';
import type { InternalPath } from '#domain/internal-path.types.js';

// Paramètre `next` : page demandée avant la connexion, rejointe ensuite. Il vient du client et s'emploie tel que
// reçu, sans être réécrit. Une valeur refusée mène à l'accueil sans erreur : la connexion, elle, est valable.

const HOME = internalPath('/');
const SECOND_FACTOR = internalPath('/login/mfa');
/** Borne l'en-tête Location, que les proxys limitent à quelques Kio. */
const received = z.string().max(2048);
/** Pages de connexion et de déconnexion : y revenir une fois connecté n'aurait pas de sens. */
const AUTH_PAGE = /^\/(?:login|logout)(?:[/?#]|$)/;

export function nextPath(value: unknown): InternalPath {
  const text = received.safeParse(value);
  if (!text.success) return HOME;
  const path = parseInternalPath(text.data);
  if (path === null || AUTH_PAGE.test(path)) return HOME;
  return path;
}

/** Page du second facteur, qui reçoit `next` à son tour et le relit par `nextPath`. */
export function secondFactorPath(next: InternalPath): InternalPath {
  if (next === HOME) return SECOND_FACTOR;
  return internalPath(`${SECOND_FACTOR}?next=${encodeURIComponent(next)}`);
}
