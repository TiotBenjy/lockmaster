// Minuteur des points de contrôle de `lockmaster serve` (SEC-21) : appelle `run` (checkpointIfDue) à
// intervalle régulier, un passage à la fois. Une erreur est remise à `onError` (déjà journalisée par
// createCheckpoint) sans arrêter le minuteur : le passage suivant réessaie. `stop` attend le passage en
// cours ; ensuite plus aucun passage n'a lieu.

export interface CheckpointTimerOptions {
  run: () => Promise<unknown>;
  intervalMs: number;
  onError: (error: unknown) => void;
}

export class CheckpointTimer {
  readonly #options: CheckpointTimerOptions;
  #interval: NodeJS.Timeout | undefined;
  #current: Promise<void> | undefined;
  #stopped = false;

  constructor(options: CheckpointTimerOptions) {
    this.#options = options;
  }

  start(): void {
    if (this.#interval !== undefined || this.#stopped) return;
    this.#interval = setInterval(() => void this.tick(), this.#options.intervalMs);
    // Le minuteur ne retient pas le processus : l'arrêt passe par stop() (SIGTERM).
    this.#interval.unref();
  }

  /** Un passage, sauf si un autre est en cours ou si le minuteur est arrêté. */
  tick(): Promise<void> {
    if (this.#stopped || this.#current !== undefined) return this.#current ?? Promise.resolve();
    this.#current = this.#options
      .run()
      .then(
        () => undefined,
        (error: unknown) => this.#options.onError(error),
      )
      .finally(() => {
        this.#current = undefined;
      });
    return this.#current;
  }

  async stop(): Promise<void> {
    this.#stopped = true;
    if (this.#interval !== undefined) clearInterval(this.#interval);
    this.#interval = undefined;
    await this.#current;
  }
}
