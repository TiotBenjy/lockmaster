import { describe, expect, it } from 'vitest';
import { deriveToken, generateSecretToken, hashToken, tokensEqual } from '#crypto/tokens.js';

describe('deriveToken', () => {
  it("dépend du jeton et de l'usage, sans être l'empreinte stockée du jeton", () => {
    const { token } = generateSecretToken();
    const derived = deriveToken(token, 'usage-a');
    expect(derived).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(deriveToken(token, 'usage-a')).toBe(derived);
    expect(deriveToken(token, 'usage-b')).not.toBe(derived);
    expect(deriveToken(generateSecretToken().token, 'usage-a')).not.toBe(derived);
    expect(derived).not.toBe(Buffer.from(hashToken(token), 'hex').toString('base64url'));
  });
});

describe('tokensEqual', () => {
  it('compare des valeurs de toute longueur', () => {
    expect(tokensEqual('abc', 'abc')).toBe(true);
    expect(tokensEqual('abc', 'abd')).toBe(false);
    expect(tokensEqual('abc', '')).toBe(false);
  });
});
