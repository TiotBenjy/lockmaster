import type { Permission } from '#auth/permissions.js';
import type { WebAccess, WebPrincipal } from '#auth/web-access.types.js';

/** Droit d'un appelant de test : permission globale (`repo` null) ou sur un dépôt. */
export interface FakeWebGrant {
  permission: Permission;
  repo: string | null;
}

/** État de la session de test ; par défaut, second facteur validé ou non exigé. */
export type FakeWebSessionState = Partial<Pick<WebPrincipal, 'mfaPending' | 'emergencyAccess'>>;

interface FakeWebSession {
  grants: readonly FakeWebGrant[];
  state: FakeWebSessionState;
}

/** Contrôle d'accès de l'interface web en mémoire : un en-tête Cookie exact identifie un appelant et ses droits. */
export class FakeWebAccess implements WebAccess {
  readonly #sessions = new Map<string, FakeWebSession>();
  readonly #repositories: readonly string[] | undefined;

  /** `repositories` : dépôts existants ; absent, tout nom de dépôt est tenu pour connu. */
  constructor(repositories?: readonly string[]) {
    this.#repositories = repositories;
  }

  /** Ouvre une session : l'en-tête Cookie `cookie` (aussi son identifiant de compte) porte ces droits. */
  signIn(cookie: string, grants: readonly FakeWebGrant[], state: FakeWebSessionState = {}): void {
    this.#sessions.set(cookie, { grants, state });
  }

  authenticate(cookieHeader: string | undefined): WebPrincipal | null {
    if (cookieHeader === undefined) return null;
    const session = this.#sessions.get(cookieHeader);
    if (session === undefined) return null;
    return {
      kind: 'session',
      userId: cookieHeader,
      sessionId: `session de ${cookieHeader}`,
      csrfToken: `csrf de ${cookieHeader}`,
      mfaPending: session.state.mfaPending ?? false,
      emergencyAccess: session.state.emergencyAccess ?? false,
    };
  }

  allows(principal: WebPrincipal, permission: Permission, repoName: string | null): boolean {
    const isUnknown = repoName !== null && this.#repositories !== undefined && !this.#repositories.includes(repoName);
    if (isUnknown) return false;
    const grants = this.#grantsOf(principal);
    return grants.some((grant) => grant.permission === permission && (grant.repo === null || grant.repo === repoName));
  }

  allowsSomewhere(principal: WebPrincipal, permission: Permission): boolean {
    return this.#grantsOf(principal).some((grant) => grant.permission === permission);
  }

  #grantsOf(principal: WebPrincipal): readonly FakeWebGrant[] {
    if (principal.mfaPending) return [];
    return this.#sessions.get(principal.userId)?.grants ?? [];
  }
}
