import type { Db } from '#db/connection.js';
import type { Clock } from '#domain/ports.js';
import type { ApiPrincipal } from './api-tokens.types.js';
import type { Permission } from './permissions.js';

// Types du contrôle d'accès de l'API (docs/02 §3.5, invariant 7). Le code est dans api-access.ts.

export interface ApiAccessOptions {
  db: Db;
  clock: Clock;
  /** auth.directory.max_staleness, en millisecondes. */
  maxDirectoryStalenessMs: number;
}

/** Ce dont la couche HTTP a besoin pour autoriser une requête, sans jamais toucher la base. */
export interface ApiAccess {
  /** Appelant authentifié par l'en-tête Authorization (Bearer seulement), ou null. */
  authenticate(authorization: string | undefined): ApiPrincipal | null;
  /**
   * Vrai si l'appelant a la permission, globalement (`repoName` null) ou sur ce dépôt. Un dépôt inconnu
   * donne faux, comme un dépôt interdit : la réponse ne révèle pas son existence.
   */
  allows(principal: ApiPrincipal, permission: Permission, repoName: string | null): boolean;
  /** Vrai si l'appelant a la permission globalement ou sur un dépôt au moins (listes filtrées par dépôt). */
  allowsSomewhere(principal: ApiPrincipal, permission: Permission): boolean;
}
