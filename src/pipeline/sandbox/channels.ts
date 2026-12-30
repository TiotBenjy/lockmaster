// Files d'attente du fil principal pour une tâche d'analyse : messages reçus d'un worker, et morceaux
// d'un flux interne remis au lecteur de l'appelant. Toutes deux peuvent échouer à tout moment (échéance,
// worker terminé, lecteur en erreur) : l'attente en cours est alors rejetée.

/** File de valeurs lue par un seul consommateur. */
export class AsyncQueue<T> {
  readonly #values: T[] = [];
  #failure: { readonly error: unknown } | undefined;
  #waiter: { resolve: (value: T) => void; reject: (error: unknown) => void } | undefined;

  push(value: T): void {
    if (this.#failure !== undefined) return;
    const waiter = this.#waiter;
    if (waiter === undefined) {
      this.#values.push(value);
      return;
    }
    this.#waiter = undefined;
    waiter.resolve(value);
  }

  /** Première erreur seulement : les suivantes (conséquences de la première) sont ignorées. */
  fail(error: unknown): void {
    if (this.#failure !== undefined) return;
    this.#failure = { error };
    const waiter = this.#waiter;
    this.#waiter = undefined;
    waiter?.reject(error);
  }

  next(): Promise<T> {
    if (this.#failure !== undefined) return Promise.reject(this.#failure.error);
    const value = this.#values.shift();
    if (value !== undefined) return Promise.resolve(value);
    return new Promise<T>((resolve, reject) => (this.#waiter = { resolve, reject }));
  }
}

/**
 * Flux interne remis au lecteur de l'appelant. Chaque morceau pris rend un crédit au worker, qui n'en
 * envoie jamais plus que sa fenêtre d'avance : la mémoire reste bornée des deux côtés.
 */
export class ChunkChannel implements AsyncIterable<Uint8Array> {
  readonly #queue = new AsyncQueue<Uint8Array | null>();
  readonly #onTaken: () => void;
  #fullyRead = false;

  constructor(onTaken: () => void) {
    this.#onTaken = onTaken;
  }

  get fullyRead(): boolean {
    return this.#fullyRead;
  }

  push(chunk: Uint8Array): void {
    this.#queue.push(chunk);
  }

  end(): void {
    this.#queue.push(null);
  }

  fail(error: unknown): void {
    this.#queue.fail(error);
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<Uint8Array> {
    for (;;) {
      const chunk = await this.#queue.next();
      if (chunk === null) {
        this.#fullyRead = true;
        return;
      }
      this.#onTaken();
      yield chunk;
    }
  }
}
