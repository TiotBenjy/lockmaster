import type { PublishLocks } from './types.js';

// Verrous de la publication (ADR-0003, R2). Un seul écrivain par canal : deux constructions du même canal
// calculeraient le même numéro de génération. Une seule publication à la fois par (cible, dépôt) : le
// pool d'un dépôt est partagé par ses canaux, et le ramassage d'un canal ne doit pas supprimer un fichier
// qu'un autre canal est en train de référencer.

export function channelLockKey(channelId: string): string {
  return `channel:${channelId}`;
}

export function targetLockKey(targetName: string, repoName: string): string {
  return `target:${targetName}:${repoName}`;
}

export class KeyedLocks implements PublishLocks {
  readonly #tails = new Map<string, Promise<unknown>>();

  async run<T>(key: string, task: () => Promise<T>): Promise<T> {
    const previous = this.#tails.get(key) ?? Promise.resolve();
    const current = previous.then(task);
    // La file ne retient pas l'échec d'une tâche : la suivante part quand même.
    const tail = current.catch(() => undefined);
    this.#tails.set(key, tail);
    try {
      return await current;
    } finally {
      if (this.#tails.get(key) === tail) this.#tails.delete(key);
    }
  }
}
