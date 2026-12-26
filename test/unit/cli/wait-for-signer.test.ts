import { describe, expect, it } from 'vitest';
import { waitForSigner } from '../../../src/cli/init/audit-and-admin.js';

// Le signataire peut démarrer juste avant `lockmaster init` (compose up -d signer, activation du
// socket) : init le relance quelques fois dans une fenêtre bornée, puis échoue (SIGNER_UNAVAILABLE).

function fakeClock() {
  let now = 0;
  return {
    now: () => now,
    sleep: async (ms: number) => {
      now += ms;
    },
  };
}

describe('waitForSigner', () => {
  it('attend un signataire qui répond au troisième essai', async () => {
    const clock = fakeClock();
    let calls = 0;
    const signer = { ping: async () => ++calls >= 3 };
    await waitForSigner(signer, { windowMs: 5_000, ...clock });
    expect(calls).toBe(3);
  });

  it('une erreur du socket compte comme une absence de réponse', async () => {
    const clock = fakeClock();
    let calls = 0;
    const signer = {
      ping: async () => {
        if (++calls < 2) throw Object.assign(new Error('ENOENT'), { code: 'SIGNER_UNAVAILABLE' });
        return true;
      },
    };
    await waitForSigner(signer, { windowMs: 5_000, ...clock });
    expect(calls).toBe(2);
  });

  it('au-delà de la fenêtre : SIGNER_UNAVAILABLE, sans essai de plus', async () => {
    const clock = fakeClock();
    let calls = 0;
    const signer = {
      ping: async () => {
        calls += 1;
        return false;
      },
    };
    await expect(waitForSigner(signer, { windowMs: 1_000, ...clock })).rejects.toMatchObject({
      code: 'SIGNER_UNAVAILABLE',
    });
    expect(calls).toBeGreaterThan(1);
    expect(clock.now()).toBeLessThanOrEqual(1_000);
  });
});
