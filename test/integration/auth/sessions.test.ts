import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { authenticateSession, listSessions, logout, revokeAccountSessions, revokeSession } from '#auth/sessions.js';
import type { SessionAdministration } from '#auth/sessions.types.js';
import { tx } from '#db/tx.js';
import { AuthBench, MINUTE_MS, SESSION_POLICY, type TestAccount } from '#test/helpers/auth-bench.js';

// Sessions de l'interface web (docs/02 §3.4, docs/05 session, A2).

let bench: AuthBench;
let alice: TestAccount;
let admin: SessionAdministration;

beforeEach(async () => {
  bench = new AuthBench('sessions');
  alice = await bench.addAccount('alice');
  admin = { recorder: bench.recorder, clock: bench.clock, actor: alice.id, ip: '192.0.2.10' };
});
afterEach(() => bench.close());

const authenticate = (cookie: string | undefined) => authenticateSession(bench.db, cookie, SESSION_POLICY, bench.now());

describe('ouverture', () => {
  it("ne stocke ni l'identifiant de session ni le jeton CSRF, seulement leurs empreintes", () => {
    const { cookie, id } = bench.openSession(alice.id);
    const session = authenticate(cookie);
    const row = JSON.stringify(bench.db.prepare('SELECT * FROM session').get());
    expect(row).toContain(id);
    expect(row).not.toContain(cookie.split('=')[1]);
    expect(row).not.toContain(session?.csrfToken);
  });

  it('chaque session a son identifiant et son jeton CSRF', () => {
    const first = authenticate(bench.openSession(alice.id).cookie);
    const second = authenticate(bench.openSession(alice.id).cookie);
    expect(first?.id).not.toBe(second?.id);
    expect(first?.csrfToken).not.toBe(second?.csrfToken);
  });

  it("neutralise l'agent du navigateur et borne sa longueur ; une adresse illisible est omise", () => {
    bench.openSession(alice.id, { userAgent: `Nav\u2028${'x'.repeat(500)}`, ip: 'pas une adresse' });
    const [session] = listSessions(bench.db, alice.id, SESSION_POLICY, bench.now());
    expect(session?.userAgent).toMatch(/^Nav\?x{252}$/);
    expect(session?.ip).toBeNull();
  });
});

describe('authentification', () => {
  it('reconnaît la session et refuse un cookie absent, mal formé ou inconnu', () => {
    const { cookie, id } = bench.openSession(alice.id);
    expect(authenticate(cookie)).toMatchObject({ id, userId: alice.id, mfaPassed: false });
    expect(authenticate(undefined)).toBeNull();
    expect(authenticate('__Host-lockmaster_session=court')).toBeNull();
    expect(authenticate(`__Host-lockmaster_session=${'A'.repeat(43)}`)).toBeNull();
    // L'empreinte stockée, lue dans une copie de la base, n'ouvre rien.
    expect(authenticate(`__Host-lockmaster_session=${id}`)).toBeNull();
  });

  it("expire après l'inactivité permise, à la milliseconde près", () => {
    const { cookie } = bench.openSession(alice.id);
    bench.clock.advance(SESSION_POLICY.idleTimeoutMs - 1);
    expect(authenticate(cookie)).not.toBeNull();
    bench.clock.advance(SESSION_POLICY.idleTimeoutMs);
    expect(authenticate(cookie)).toBeNull();
  });

  it('expire à sa durée maximale malgré une activité continue', () => {
    const { cookie } = bench.openSession(alice.id);
    const steps = SESSION_POLICY.maxLifetimeMs / (10 * MINUTE_MS);
    for (let step = 1; step < steps; step++) {
      bench.clock.advance(10 * MINUTE_MS);
      expect(authenticate(cookie)).not.toBeNull();
    }
    bench.clock.advance(10 * MINUTE_MS);
    expect(authenticate(cookie)).toBeNull();
  });

  it("n'écrit la dernière activité qu'au plus une fois par minute", () => {
    const { cookie } = bench.openSession(alice.id);
    const openedAt = bench.now();
    const lastSeen = () => (bench.db.prepare('SELECT last_seen_at AS at FROM session').get() as { at: number }).at;
    bench.clock.advance(MINUTE_MS - 1);
    authenticate(cookie);
    expect(lastSeen()).toBe(openedAt);
    bench.clock.advance(1);
    authenticate(cookie);
    expect(lastSeen()).toBe(openedAt + MINUTE_MS);
  });

  it("une inactivité permise plus courte que la minute n'expire pas une session active", () => {
    const policy = { ...SESSION_POLICY, idleTimeoutMs: 20_000 };
    const { cookie } = bench.openSession(alice.id);
    for (let step = 0; step < 10; step++) {
      bench.clock.advance(15_000);
      expect(authenticateSession(bench.db, cookie, policy, bench.now())).not.toBeNull();
    }
  });

  it('refuse aussitôt un compte désactivé', () => {
    const { cookie } = bench.openSession(alice.id);
    bench.db.prepare('UPDATE account SET disabled = 1').run();
    expect(authenticate(cookie)).toBeNull();
  });
});

describe('déconnexion et révocation, avec leur entrée d audit', () => {
  it('déconnecte la seule session courante', () => {
    const current = bench.openSession(alice.id);
    const other = bench.openSession(alice.id);
    tx(bench.db, (t) => logout(t, admin, { id: current.id, userId: alice.id }));
    expect(authenticate(current.cookie)).toBeNull();
    expect(authenticate(other.cookie)).not.toBeNull();
    expect(bench.audit()).toMatchObject([{ action: 'session.logout', actor: alice.id, target: alice.id }]);
  });

  it("liste les sessions vivantes du compte, sans celles d'un autre ni les expirées", async () => {
    const bob = await bench.addAccount('bob');
    bench.openSession(bob.id);
    bench.openSession(alice.id);
    bench.clock.advance(SESSION_POLICY.idleTimeoutMs);
    const { id } = bench.openSession(alice.id);
    const sessions = listSessions(bench.db, alice.id, SESSION_POLICY, bench.now());
    expect(sessions.map((session) => session.id)).toEqual([id]);
  });

  it("révoque une session du compte nommé, jamais celle d'un autre", async () => {
    const bob = await bench.addAccount('bob');
    const { id, cookie } = bench.openSession(alice.id);
    const revokeFor = (accountId: string) => tx(bench.db, (t) => revokeSession(t, admin, { id, userId: accountId }));
    expect(() => revokeFor(bob.id)).toThrow(expect.objectContaining({ code: 'SESSION_NOT_FOUND' }));
    expect(authenticate(cookie)).not.toBeNull();
    revokeFor(alice.id);
    expect(authenticate(cookie)).toBeNull();
    expect(bench.audit()).toMatchObject([
      { action: 'session.revoke', target: alice.id, ip: '192.0.2.10', details: { count: 1, reason: 'requested' } },
    ]);
  });

  it.each(['password_change', 'role_change', 'account_disabled'] as const)(
    'révoque toutes les sessions du compte : %s',
    async (reason) => {
      const bob = await bench.addAccount('bob');
      const sessions = [bench.openSession(alice.id), bench.openSession(alice.id)];
      const other = bench.openSession(bob.id);
      const revoked = tx(bench.db, (t) => revokeAccountSessions(t, admin, { userId: alice.id, reason }));
      expect(revoked).toBe(2);
      for (const { cookie } of sessions) expect(authenticate(cookie)).toBeNull();
      expect(authenticate(other.cookie)).not.toBeNull();
      expect(bench.audit()).toMatchObject([
        { action: 'session.revoke', target: alice.id, details: { count: 2, reason } },
      ]);
    },
  );

  it("n'écrit rien pour un compte sans session", () => {
    const input = { userId: alice.id, reason: 'role_change' } as const;
    expect(tx(bench.db, (t) => revokeAccountSessions(t, admin, input))).toBe(0);
    expect(bench.audit()).toEqual([]);
  });

  it('la révocation est annulée avec le changement qui échoue', () => {
    const { cookie } = bench.openSession(alice.id);
    const change = () =>
      tx(bench.db, (t) => {
        revokeAccountSessions(t, admin, { userId: alice.id, reason: 'role_change' });
        throw new Error('changement refusé');
      });
    expect(change).toThrow('changement refusé');
    expect(authenticate(cookie)).not.toBeNull();
    expect(bench.audit()).toEqual([]);
  });
});
