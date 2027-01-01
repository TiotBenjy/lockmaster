import { describe, expect, it } from 'vitest';
import { assertRouteDeclared } from '#http/route-guard.js';

// SEC-11 : une route sans permission ne s'ouvre à toute session que pour ce qui appartient à l'appelant (`/me/`).

const declare = (url: string, config: object) => () => assertRouteDeclared({ url, method: 'GET', config });

describe('SEC-11 : déclaration anySession', () => {
  it('admise sous /me/ seulement', () => {
    expect(declare('/me/tokens', { anySession: true })).not.toThrow();
    for (const url of ['/admin/users', '/api/v1/me/tokens', '/me', '/mesures']) {
      expect(declare(url, { anySession: true })).toThrow(/anySession réservé/);
    }
  });

  it.each([
    ['valeur fausse', { anySession: false }],
    ['avec public', { anySession: true, public: true }],
    ['avec une permission', { anySession: true, perm: 'user:manage' }],
    ['avec mfaPending', { anySession: true, mfaPending: true }],
    ['avec une portée', { anySession: true, anyRepo: true }],
    ['avec globalScope', { anySession: true, globalScope: true }],
  ])('refusée %s', (_label, config) => {
    expect(declare('/me/tokens', config)).toThrow(/anySession|mfaPending/);
  });
});
