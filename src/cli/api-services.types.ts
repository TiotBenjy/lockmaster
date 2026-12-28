import type { AuditRecorder } from '#audit/types.js';
import type { ApiAccess } from '#auth/api-access.types.js';
import type { Db } from '#db/connection.js';
import type { Clock } from '#domain/ports.js';
import type { IngestDeps } from '#pipeline/ingest.types.js';
import type { TargetEndpoint } from '#publish/verify.types.js';

// Types de l'assemblage des services de l'API. Le code est dans api-services.ts.

export interface ApiServicesParts {
  db: Db;
  recorder: AuditRecorder;
  clock: Clock;
  newId: () => string;
  access: ApiAccess;
  ingest: IngestDeps;
  endpoints: readonly TargetEndpoint[];
  /** Réveille l'exécuteur de jobs après une mise en file. */
  notifyJobs(): void;
  uploadsPerPrincipal: number;
}
