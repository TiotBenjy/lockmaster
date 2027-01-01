import { describe, expect, it } from 'vitest';
import type { WebAccess, WebPrincipal } from '#auth/web-access.types.js';

/** Dépôts que connaît le contrôle d'accès testé ; `INCONNU` n'en fait pas partie. */
export const KNOWN_REPOSITORIES = ['debian', 'alpine'] as const;
const UNKNOWN_REPOSITORY = 'inconnu';

/** Contrôle d'accès testé ; chaque méthode ouvre une session et rend son en-tête Cookie. */
export interface WebAccessHarness {
  access: WebAccess;
  /** Lecture (`repo:read`, et elle seule) sur ce dépôt, ou globale (null). */
  readerOf(repoName: (typeof KNOWN_REPOSITORIES)[number] | null): string;
  /** Mêmes droits que la lecture globale, mais second facteur exigé et pas encore validé. */
  readerAwaitingMfa(): string;
  withoutRights(): string;
}

/** Suite de conformité du contrôle d'accès de l'interface web : sessions réelles et faux. */
export function describeWebAccessContract(make: () => WebAccessHarness): void {
  describe('contrat WebAccess', () => {
    function principalOf(access: WebAccess, cookie: string): WebPrincipal {
      const principal = access.authenticate(cookie);
      if (principal === null) throw new Error('session refusée');
      return principal;
    }

    it('rend null sans cookie ou pour un cookie inconnu, sans lever', () => {
      const { access, readerOf } = make();
      readerOf(null);
      for (const header of [undefined, '', 'autre=1', ';;;', '__Host-lockmaster_session=']) {
        expect(access.authenticate(header)).toBeNull();
      }
    });

    it('rend le même appelant à chaque requête, avec un jeton CSRF propre à sa session', () => {
      const { access, readerOf } = make();
      const [first, second] = [readerOf('debian'), readerOf(null)];
      const principal = principalOf(access, first);
      expect(principal).toEqual(principalOf(access, first));
      expect(principal).toMatchObject({ kind: 'session', mfaPending: false });
      expect(principal.csrfToken).not.toBe('');
      expect(principal.csrfToken).not.toBe(principalOf(access, second).csrfToken);
      expect(principal.sessionId).not.toBe(principalOf(access, second).sessionId);
    });

    it('un droit limité à un dépôt ne vaut que sur lui', () => {
      const { access, readerOf } = make();
      const principal = principalOf(access, readerOf('debian'));
      expect(access.allows(principal, 'repo:read', 'debian')).toBe(true);
      for (const repoName of ['alpine', UNKNOWN_REPOSITORY, null]) {
        expect(access.allows(principal, 'repo:read', repoName)).toBe(false);
      }
      expect(access.allowsSomewhere(principal, 'repo:read')).toBe(true);
    });

    it('un droit global vaut partout, sauf sur un dépôt inconnu', () => {
      const { access, readerOf } = make();
      const principal = principalOf(access, readerOf(null));
      for (const repoName of [...KNOWN_REPOSITORIES, null]) {
        expect(access.allows(principal, 'repo:read', repoName)).toBe(true);
      }
      expect(access.allows(principal, 'repo:read', UNKNOWN_REPOSITORY)).toBe(false);
    });

    it('refuse une permission non accordée, et tout sans droits', () => {
      const { access, readerOf, withoutRights } = make();
      const reader = principalOf(access, readerOf(null));
      expect(access.allows(reader, 'pkg:upload', 'debian')).toBe(false);
      expect(access.allowsSomewhere(reader, 'pkg:upload')).toBe(false);
      const nobody = principalOf(access, withoutRights());
      expect(access.allows(nobody, 'repo:read', 'debian')).toBe(false);
      expect(access.allowsSomewhere(nobody, 'repo:read')).toBe(false);
    });

    it("n'accorde rien tant que le second facteur est attendu (SEC-10)", () => {
      const { access, readerAwaitingMfa } = make();
      const principal = principalOf(access, readerAwaitingMfa());
      expect(principal.mfaPending).toBe(true);
      for (const repoName of [...KNOWN_REPOSITORIES, null]) {
        expect(access.allows(principal, 'repo:read', repoName)).toBe(false);
      }
      expect(access.allowsSomewhere(principal, 'repo:read')).toBe(false);
    });
  });
}
