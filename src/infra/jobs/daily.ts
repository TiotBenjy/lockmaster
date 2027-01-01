import { LockmasterError } from '#domain/errors.js';
import type { Clock } from '#domain/ports.js';
import type { DailyScheduleOptions, DailyTime } from './daily.types.js';

// Planification quotidienne à heure locale fixe (`[feeds] refresh_at`, docs/04 §6). Une heure par jour
// suffit : pas d'expression cron, donc pas de dépendance. La tâche planifiée se contente de mettre un job en
// file ; c'est la file qui l'exécute, le reprend après un redémarrage et le rejoue en cas d'échec.

/** HH:MM sur 24 heures. */
const DAILY_TIME = /^([01][0-9]|2[0-3]):([0-5][0-9])$/;

export function parseDailyTime(text: string): DailyTime {
  const match = DAILY_TIME.exec(text);
  if (match === null) throw new LockmasterError('CONFIG_INVALID', `heure quotidienne illisible : ${text}`);
  return { hour: Number(match[1]), minute: Number(match[2]) };
}

/** Délai jusqu'à la prochaine occurrence, à l'heure locale ; le lendemain si l'heure est atteinte. */
export function msUntilDaily(now: Date, at: DailyTime): number {
  const next = new Date(now.getTime());
  next.setHours(at.hour, at.minute, 0, 0);
  if (next.getTime() <= now.getTime()) next.setDate(next.getDate() + 1);
  return next.getTime() - now.getTime();
}

/** Instant de la dernière occurrence atteinte, à l'heure locale : celle du jour, ou de la veille si elle est à venir. */
export function lastDailyOccurrence(now: Date, at: DailyTime): number {
  const last = new Date(now.getTime());
  last.setHours(at.hour, at.minute, 0, 0);
  if (last.getTime() > now.getTime()) last.setDate(last.getDate() - 1);
  return last.getTime();
}

export class DailySchedule {
  readonly #clock: Clock;
  readonly #at: DailyTime;
  readonly #run: () => void;
  readonly #onError: (error: unknown) => void;
  #timer: NodeJS.Timeout | undefined;
  #stopped = false;

  constructor(options: DailyScheduleOptions) {
    this.#clock = options.clock;
    this.#at = options.at;
    this.#run = options.run;
    this.#onError = options.onError ?? (() => undefined);
  }

  start(): void {
    this.#stopped = false;
    this.#schedule();
  }

  stop(): void {
    this.#stopped = true;
    clearTimeout(this.#timer);
  }

  #schedule(): void {
    if (this.#stopped) return;
    this.#timer = setTimeout(() => this.#fire(), msUntilDaily(this.#clock.now(), this.#at));
    this.#timer.unref();
  }

  #fire(): void {
    try {
      this.#run();
    } catch (error) {
      this.#onError(error);
    }
    this.#schedule();
  }
}
