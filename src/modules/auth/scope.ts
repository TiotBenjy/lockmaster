import type { Role } from '#db/schema.js';
import { isRepositoryName } from '#domain/repository.js';
import { isPermission, PERMISSIONS, type Permission } from './permissions.js';
import type { RoleGrant, TokenScope } from './scope.types.js';

// Résolution des droits (docs/02 §3.5). Refus par défaut : sans rôle qui l'accorde, une permission est
// refusée. Un rôle limité à un dépôt ne vaut que pour une permission à portée dépôt, sur ce dépôt, et ne
// peut pas dépasser maintainer (auditor et admin sont uniquement globaux).

const READER: readonly Permission[] = ['repo:read'];
const UPLOADER: readonly Permission[] = [...READER, 'pkg:upload'];
const MAINTAINER: readonly Permission[] = [
  ...UPLOADER,
  'pkg:delete',
  'pkg:promote',
  'import:run',
  'review:decide',
  'waiver:manage',
];

const ROLE_PERMISSIONS: Readonly<Record<Role, readonly Permission[]>> = {
  reader: READER,
  uploader: UPLOADER,
  maintainer: MAINTAINER,
  auditor: ['repo:read', 'audit:read', 'system:read'],
  admin: PERMISSIONS,
};

const GLOBAL_ONLY_ROLES: ReadonlySet<Role> = new Set(['auditor', 'admin']);

/** Permissions qui portent sur le dépôt de la ressource visée. */
const REPO_SCOPED: ReadonlySet<Permission> = new Set([
  'repo:read',
  'pkg:upload',
  'pkg:delete',
  'pkg:promote',
  'review:decide',
  'repo:manage',
  'import:run',
  'waiver:manage',
]);

/** Vrai si la permission porte sur un dépôt : une route qui la déclare doit dire lequel (SEC-11). */
export function isRepositoryScoped(permission: Permission): boolean {
  return REPO_SCOPED.has(permission);
}

function grantAllows(grant: RoleGrant, permission: Permission, repoId: string | null): boolean {
  if (!ROLE_PERMISSIONS[grant.role].includes(permission)) return false;
  if (grant.repoId === null) return true;
  if (GLOBAL_ONLY_ROLES.has(grant.role)) return false;
  if (!REPO_SCOPED.has(permission)) return false;
  return repoId !== null && grant.repoId === repoId;
}

/** Vrai si l'un des rôles accorde `permission` sur le dépôt `repoId` (null : ressource globale). */
export function rolesAllow(grants: readonly RoleGrant[], permission: Permission, repoId: string | null): boolean {
  return grants.some((grant) => grantAllows(grant, permission, repoId));
}

/** Vrai si `after` accorde une permission que `before` n'accordait pas, globalement ou sur un dépôt (SEC-08). */
export function gainsRights(before: readonly RoleGrant[], after: readonly RoleGrant[]): boolean {
  return after.some((grant) =>
    ROLE_PERMISSIONS[grant.role].some((permission) => {
      const isGranted = grantAllows(grant, permission, grant.repoId);
      return isGranted && !rolesAllow(before, permission, grant.repoId);
    }),
  );
}

/**
 * Lit une portée de jeton : `<permission>` ou `<permission>:<nom de dépôt>`. Rend null pour une forme
 * inconnue, et pour un dépôt accolé à une permission globale.
 */
export function parseScope(scope: string): TokenScope | null {
  const parts = scope.split(':');
  if (parts.length < 2 || parts.length > 3) return null;
  const permission = `${parts[0]}:${parts[1]}`;
  if (!isPermission(permission)) return null;
  if (parts.length === 2) return { permission, repoName: null };

  const repoName = parts[2] ?? '';
  if (!isRepositoryName(repoName)) return null;
  if (!REPO_SCOPED.has(permission)) return null;
  return { permission, repoName };
}

function scopeCovers(scope: TokenScope, permission: Permission, repoName: string | null): boolean {
  if (scope.permission !== permission) return false;
  if (scope.repoName === null) return true;
  return repoName !== null && scope.repoName === repoName;
}

/** Vrai si l'une des portées couvre `permission` sur le dépôt nommé `repoName` (null : ressource globale). */
export function scopesAllow(scopes: readonly string[], permission: Permission, repoName: string | null): boolean {
  for (const text of scopes) {
    const scope = parseScope(text);
    if (scope !== null && scopeCovers(scope, permission, repoName)) return true;
  }
  return false;
}
