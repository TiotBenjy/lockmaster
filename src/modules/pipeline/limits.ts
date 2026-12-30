import { LockmasterError } from '#domain/errors.js';
import type { Clock } from '#domain/ports.js';
import type { TaskSlots } from './limits.types.js';

// Limites de la réception des paquets (docs/02 §3.7, SEC-22, R4) : quota journalier d'octets reçus par
// compte, nombre d'analyses simultanées, et suivi des uploads en cours par contenu (pour ne supprimer le
// blob d'un upload refusé que si aucun autre upload du même contenu n'est en cours).

const DAY_MS = 86_400_000;

/**
 * Octets reçus par compte et par jour UTC, uploads refusés compris : un jeton volé ne peut pas remplir
 * le disque en envoyant des paquets invalides. Compteur en mémoire, remis à zéro au redémarrage.
 */
export class UploadQuota {
  readonly #maxBytesPerDay: number;
  readonly #clock: Clock;
  readonly #received = new Map<string, { day: number; bytes: number }>();

  constructor(maxBytesPerDay: number, clock: Clock) {
    this.#maxBytesPerDay = maxBytesPerDay;
    this.#clock = clock;
  }

  /** Compte `bytes` reçus pour `userId` ; lève PKG_QUOTA_EXCEEDED au-delà du quota du jour. */
  charge(userId: string, bytes: number): void {
    const day = Math.floor(this.#clock.now().getTime() / DAY_MS);
    let entry = this.#received.get(userId);
    if (entry === undefined || entry.day !== day) {
      entry = { day, bytes: 0 };
      this.#received.set(userId, entry);
    }
    entry.bytes += bytes;
    if (entry.bytes > this.#maxBytesPerDay) {
      throw new LockmasterError('PKG_QUOTA_EXCEEDED', 'quota journalier d upload atteint');
    }
  }
}

/** Au plus `max` tâches à la fois (analyse des paquets dans le fil principal, en attendant le pool de M4). */
export class Semaphore implements TaskSlots {
  readonly #max: number;
  #running = 0;
  readonly #waiting: Array<() => void> = [];

  constructor(max: number) {
    this.#max = max;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.#running < this.#max) {
      this.#running++;
    } else {
      // La place est transmise par la tâche qui se termine : `#running` ne change pas.
      await new Promise<void>((resolve) => this.#waiting.push(resolve));
    }
    try {
      return await task();
    } finally {
      const next = this.#waiting.shift();
      if (next === undefined) this.#running--;
      else next();
    }
  }
}

/** Uploads en cours par sha256 de contenu. */
export class BlobClaims {
  readonly #claims = new Map<string, number>();

  claim(sha256: string): void {
    this.#claims.set(sha256, (this.#claims.get(sha256) ?? 0) + 1);
  }

  /** Libère une réclamation ; rend vrai si plus aucun upload de ce contenu n'est en cours. */
  release(sha256: string): boolean {
    const remaining = (this.#claims.get(sha256) ?? 1) - 1;
    if (remaining > 0) {
      this.#claims.set(sha256, remaining);
      return false;
    }
    this.#claims.delete(sha256);
    return true;
  }
}
