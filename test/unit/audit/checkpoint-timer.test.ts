import { describe, expect, it } from 'vitest';
import { CheckpointTimer } from '../../../src/audit/checkpoint-timer.js';

// Minuteur des points de contrôle de `lockmaster serve` (SEC-21, décision du 2026-12-19 : 1000 entrées ou
// 1 h) : un passage à la fois, une erreur journalisée ne l'arrête pas, stop() attend le passage en cours.

function deferred() {
  let resolve: () => void = () => {};
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

describe('CheckpointTimer', () => {
  it('un seul passage à la fois : un tick pendant un passage en cours ne relance rien', async () => {
    const gate = deferred();
    let calls = 0;
    const timer = new CheckpointTimer({
      run: async () => {
        calls += 1;
        await gate.promise;
      },
      intervalMs: 60_000,
      onError: () => {},
    });
    const first = timer.tick();
    const second = timer.tick();
    gate.resolve();
    await Promise.all([first, second]);
    expect(calls).toBe(1);
    await timer.tick();
    expect(calls).toBe(2);
  });

  it('une erreur est remise à onError et le passage suivant a lieu', async () => {
    const errors: unknown[] = [];
    let calls = 0;
    const timer = new CheckpointTimer({
      run: async () => {
        calls += 1;
        if (calls === 1) throw new Error('signataire indisponible');
      },
      intervalMs: 60_000,
      onError: (error) => errors.push(error),
    });
    await timer.tick();
    await timer.tick();
    expect(calls).toBe(2);
    expect(errors).toHaveLength(1);
  });

  it('stop() attend le passage en cours puis plus aucun passage', async () => {
    const gate = deferred();
    let calls = 0;
    let finished = false;
    const timer = new CheckpointTimer({
      run: async () => {
        calls += 1;
        await gate.promise;
        finished = true;
      },
      intervalMs: 60_000,
      onError: () => {},
    });
    timer.start();
    const running = timer.tick();
    const stopping = timer.stop();
    gate.resolve();
    await stopping;
    expect(finished).toBe(true);
    await running;
    await timer.tick();
    expect(calls).toBe(1);
  });
});
