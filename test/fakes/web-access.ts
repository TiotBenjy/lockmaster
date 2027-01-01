import type { Permission } from '#auth/permissions.js';
import type { WebAccess, WebPrincipal } from '#auth/web-access.types.js';

/** Droit d'un appelant de test : permission globale (`repo` null) ou sur un dépôt. */
export interface FakeWebGrant {
  permission: Permission;
  repo: string | null;
}

/** Contrôle d'accès de l'interface web en mémoire : un en-tête Cookie exact identifie un appelant et ses droits. */
export class FakeWebAccess implements WebAccess {
  readonly #grants = new Map<string, readonly FakeWebGrant[]>();

  /** Ouvre une session : l'en-tête Cookie `cookie` (aussi son identifiant de compte) porte ces droits. */
  signIn(cookie: string, grants: readonly FakeWebGrant[]): void {
    this.#grants.set(cookie, grants);
  }

  authenticate(cookieHeader: string | undefined): WebPrincipal | null {
    if (cookieHeader === undefined || !this.#grants.has(cookieHeader)) return null;
    return { kind: 'session', userId: cookieHeader };
  }

  allows(principal: WebPrincipal, permission: Permission, repoName: string | null): boolean {
    const grants = this.#grants.get(principal.userId) ?? [];
    return grants.some((grant) => grant.permission === permission && (grant.repo === null || grant.repo === repoName));
  }

  allowsSomewhere(principal: WebPrincipal, permission: Permission): boolean {
    const grants = this.#grants.get(principal.userId) ?? [];
    return grants.some((grant) => grant.permission === permission);
  }
}
