import type { Clock } from '#domain/ports.js';

// Types de la planification quotidienne. Le code est dans daily.ts.

export interface DailyTime {
  readonly hour: number;
  readonly minute: number;
}

export interface DailyScheduleOptions {
  readonly clock: Clock;
  /** Heure locale du serveur. */
  readonly at: DailyTime;
  /** Appelée à chaque échéance ; une exception est confiée à `onError` sans arrêter la planification. */
  readonly run: () => void;
  readonly onError?: (error: unknown) => void;
}
