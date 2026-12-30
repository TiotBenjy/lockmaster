import type { JobTable } from '../schema.js';

// Types de la file de jobs (docs/05 job). Le code est dans jobs.ts.

export type JobState = JobTable['state'];

export interface JobRecord {
  id: string;
  kind: string;
  payload: Record<string, unknown>;
  state: JobState;
  attempts: number;
  runAfter: number;
  /** Code d'erreur stable du dernier échec, jamais un message brut. */
  error: string | null;
  dedupeKey: string | null;
}

export interface NewJob {
  id: string;
  kind: string;
  payload: Record<string, unknown>;
  dedupeKey: string | null;
  runAfter: number;
  createdBy: string | null;
}
