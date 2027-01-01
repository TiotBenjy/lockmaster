/** Nombre d'opérations en cours par clé (compte, client) ; une clé sans opération n'occupe pas de mémoire. */
export class KeyedSlots {
  readonly #running = new Map<string, number>();
  readonly #max: number;

  constructor(max: number) {
    this.#max = max;
  }

  acquire(key: string): boolean {
    const running = this.#running.get(key) ?? 0;
    if (running >= this.#max) return false;
    this.#running.set(key, running + 1);
    return true;
  }

  release(key: string): void {
    const running = (this.#running.get(key) ?? 1) - 1;
    if (running <= 0) this.#running.delete(key);
    else this.#running.set(key, running);
  }
}
