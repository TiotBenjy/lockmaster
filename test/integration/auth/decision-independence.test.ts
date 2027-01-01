import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mayDecideFor } from '#auth/decision-independence.js';
import { DAY_MS, HOST, IdentityBench } from '#test/helpers/identity-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// Qui peut décider du dépôt d'un autre (SEC-08, SEC-18) : contrôle fourni à la revue, qui l'appellera dans sa
// transaction.

let bench: IdentityBench;
let alice: string;
let bob: string;
let carol: string;

beforeEach(async () => {
  bench = new IdentityBench('independance');
  alice = await bench.established('alice', 'admin');
  bob = await bench.established('bob', 'admin');
  carol = await bench.established('carol');
});
afterEach(() => bench.close());

const decision = (deciderId: string, authorId: string) => mayDecideFor(bench.db, { deciderId, authorId }, bench.now());

describe('mayDecideFor', () => {
  it('admet un décideur établi, sans lien avec le compte du déposant', () => {
    expect(decision(alice, carol)).toBe('allowed');
  });

  it('refuse à qui a posé le mot de passe du déposant ; les autres décident', async () => {
    await bench.service.setPassword(bench.session(alice), carol, testPassword());
    expect(decision(alice, carol)).toBe('author_controlled');
    expect(decision(bob, carol)).toBe('allowed');
  });

  it('une adresse changée ensuite par un autre admin ne blanchit pas celui qui connaît le mot de passe', async () => {
    await bench.service.setPassword(bench.session(alice), carol, testPassword());
    bench.service.updateProfile(bench.session(bob), carol, { email: 'carol@example.org' });
    expect(decision(alice, carol)).toBe('author_controlled');
  });

  it('refuse à qui a créé le compte du déposant, même si un autre a changé le mot de passe', async () => {
    const input = { username: 'dave', displayName: '', email: '', password: testPassword() };
    const dave = await bench.service.createAccount(bench.session(alice), input);
    await bench.service.setPassword(bench.session(bob), dave.id, testPassword());
    expect(decision(alice, dave.id)).toBe('author_controlled');
    expect(decision(bob, dave.id)).toBe('author_controlled');
    await bench.service.setPassword(HOST, dave.id, testPassword());
    expect(decision(alice, dave.id)).toBe('author_controlled');
    expect(decision(bob, dave.id)).toBe('author_controlled');
    bench.service.releaseAccount(HOST, dave.id);
    expect(decision(alice, dave.id)).toBe('allowed');
    expect(decision(bob, dave.id)).toBe('allowed');
  });

  it('refuse un décideur créé ou élevé depuis moins de 24 heures', () => {
    bench.service.approve(
      bench.session(bob),
      bench.request(bench.session(alice), { kind: 'member.add', groupId: bench.adminGroup(), accountId: carol }),
    );
    expect(decision(carol, alice)).toBe('recently_elevated');
    bench.clock.advance(DAY_MS);
    expect(decision(carol, alice)).toBe('allowed');
  });

  it('refuse de décider pour soi, et pour un compte ou un décideur inconnu ou désactivé', () => {
    expect(decision(alice, alice)).toBe('author_controlled');
    expect(decision(alice, 'absent')).toBe('unknown_account');
    expect(decision('absent', alice)).toBe('unknown_account');
    bench.service.disableAccount(bench.session(alice), bob);
    expect(decision(bob, carol)).toBe('unknown_account');
    expect(decision(alice, bob)).toBe('allowed');
  });
});
