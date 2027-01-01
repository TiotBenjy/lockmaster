import type { Db } from '#db/connection.js';
import type { Clock } from '#domain/ports.js';
import type { JobHandler } from '#jobs/types.js';
import type { Logger } from '#log';
import type { SessionPolicy } from './sessions.types.js';

// Types de la purge des sessions expirées. Le code est dans session-purge.ts.

export interface SessionPurgeOptions {
  db: Db;
  clock: Clock;
  logger: Logger;
  newId: () => string;
  sessions: SessionPolicy;
  notifyJobs: () => void;
}

export interface SessionPurge {
  handler: JobHandler;
  /** Met une purge en file, puis une chaque jour. */
  start(): void;
  stop(): void;
}
