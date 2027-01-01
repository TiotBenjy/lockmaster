import { describe, expect, it } from 'vitest';
import { expiredCookie, readTokenCookie, SESSION_COOKIE, tokenCookie } from '#auth/cookies.js';
import { generateSecretToken } from '#crypto/tokens.js';

// Cookies de l'interface web (ADR-0004) : préfixe __Host-, Secure, HttpOnly, SameSite=Strict, Path=/.

const { token } = generateSecretToken();

describe('tokenCookie', () => {
  it('pose les attributs exigés par __Host-, sans Domain', () => {
    expect(tokenCookie(SESSION_COOKIE, token)).toBe(
      `__Host-lockmaster_session=${token}; Path=/; Secure; HttpOnly; SameSite=Strict`,
    );
  });

  it.each(['', 'court', `${'a'.repeat(42)};`, `${'a'.repeat(43)}\r\nSet-Cookie: x=1`])(
    'refuse une valeur qui n est pas un jeton : %j',
    (value) => {
      expect(() => tokenCookie(SESSION_COOKIE, value)).toThrow(expect.objectContaining({ code: 'COOKIE_INVALID' }));
    },
  );

  it('efface un cookie avec les mêmes attributs', () => {
    expect(expiredCookie(SESSION_COOKIE)).toBe(
      '__Host-lockmaster_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0',
    );
  });
});

describe('readTokenCookie', () => {
  it('lit le cookie nommé parmi d autres', () => {
    expect(readTokenCookie(`a=1; ${SESSION_COOKIE}=${token}; b=2`, SESSION_COOKIE)).toBe(token);
    expect(readTokenCookie(`a=1;\t ${SESSION_COOKIE}=${token} \t;b=2`, SESSION_COOKIE)).toBe(token);
  });

  it('un faux doublon, au nom précédé d une espace insécable, n évince pas le vrai cookie', () => {
    const planted = `\u00a0${SESSION_COOKIE}=${generateSecretToken().token}`;
    expect(readTokenCookie(`${planted}; ${SESSION_COOKIE}=${token}`, SESSION_COOKIE)).toBe(token);
    expect(readTokenCookie(`${SESSION_COOKIE}=${token}; ${planted}`, SESSION_COOKIE)).toBe(token);
  });

  it.each([
    ['en-tête absent', undefined],
    ['cookie absent', 'a=1'],
    ['valeur vide', `${SESSION_COOKIE}=`],
    ['valeur trop longue', `${SESSION_COOKIE}=${token}A`],
    ['valeur entre guillemets', `${SESSION_COOKIE}="${token}"`],
    ['nom sans le préfixe', `lockmaster_session=${token}`],
    ['nom en autre casse', `__host-lockmaster_session=${token}`],
    // Un navigateur ne protège pas ces noms : le préfixe __Host- n'y est pas au début.
    ['nom précédé d une espace insécable', `\u00a0${SESSION_COOKIE}=${token}`],
    ['nom précédé d une marque d ordre des octets', `\ufeff${SESSION_COOKIE}=${token}`],
    ['nom précédé d une tabulation verticale', `\v${SESSION_COOKIE}=${token}`],
    ['valeur suivie d une espace insécable', `${SESSION_COOKIE}=${token}\u00a0`],
    ['cookie répété', `${SESSION_COOKIE}=${token}; ${SESSION_COOKIE}=${token}`],
  ])('ignore : %s', (_label, header) => {
    expect(readTokenCookie(header, SESSION_COOKIE)).toBeUndefined();
  });
});
