import { describe, expect, it } from 'vitest';
import { assertRouteDeclared } from '#http/route-guard.js';

// `longBody` (docs/02 §3.6) : délai long de réception du corps, réservé à une écriture sous permission.

const UPLOAD = { perm: 'pkg:upload', repoParam: 'repo' };
const URL = '/api/v1/repos/:repo/packages';

describe('assertRouteDeclared : longBody', () => {
  it('accepte une écriture sous permission', () => {
    const route = { url: URL, method: 'PUT', config: { ...UPLOAD, longBody: true } };
    expect(() => assertRouteDeclared(route)).not.toThrow();
  });

  it.each([
    ['sur une route publique', { url: '/login', method: 'POST', config: { public: true, longBody: true } }],
    ['sur une lecture', { url: URL, method: 'GET', config: { ...UPLOAD, longBody: true } }],
    ['non booléen', { url: URL, method: 'PUT', config: { ...UPLOAD, longBody: '15m' } }],
  ])('refuse longBody %s', (_label, route) => {
    expect(() => assertRouteDeclared(route)).toThrow(/longBody/);
  });
});
