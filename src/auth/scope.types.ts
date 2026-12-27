import type { Role } from '#db/schema.js';
import type { Permission } from './permissions.js';

// Types de la résolution des droits (docs/02 §3.5). Le code est dans scope.ts.

/** Rôle attribué par un groupe : global (`repoId` null) ou limité à un dépôt. */
export interface RoleGrant {
  role: Role;
  repoId: string | null;
}

/** Portée d'un jeton d'API, lue dans sa forme texte `<permission>` ou `<permission>:<dépôt>`. */
export interface TokenScope {
  permission: Permission;
  /** null : la permission vaut pour tous les dépôts que le propriétaire peut atteindre. */
  repoName: string | null;
}

/** Ressource visée par une requête : un dépôt, ou rien pour une ressource globale. */
export type ResourceRepo = { id: string; name: string } | null;
