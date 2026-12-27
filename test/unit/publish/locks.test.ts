import { describe, expect, it } from 'vitest';
import { KeyedLocks } from '#publish/locks.js';

// Verrous de la publication : même clé -> exécution l'une après l'autre ; clés distinctes -> en parallèle ;
// l'échec d'une tâche ne bloque pas les suivantes.

function deferred() {
  let resolve: () => void = () => undefined;
  const promise = new Promise<void>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

describe('KeyedLocks', () => {
  it('sérialise les tâches de même clé dans leur ordre d arrivée', async () => {
    const locks = new KeyedLocks();
    const order: string[] = [];
    const gate = deferred();
    const first = locks.run('a', async () => {
      order.push('début 1');
      await gate.promise;
      order.push('fin 1');
    });
    const second = locks.run('a', async () => {
      order.push('début 2');
    });
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(order).toEqual(['début 1']);
    gate.resolve();
    await Promise.all([first, second]);
    expect(order).toEqual(['début 1', 'fin 1', 'début 2']);
  });

  it('laisse passer une autre clé et poursuit après un échec', async () => {
    const locks = new KeyedLocks();
    const gate = deferred();
    const blocked = locks.run('a', () => gate.promise);
    expect(await locks.run('b', async () => 'libre')).toBe('libre');
    gate.resolve();
    await blocked;
    await expect(locks.run('a', async () => Promise.reject(new Error('panne')))).rejects.toThrow('panne');
    expect(await locks.run('a', async () => 'suite')).toBe('suite');
  });
});
