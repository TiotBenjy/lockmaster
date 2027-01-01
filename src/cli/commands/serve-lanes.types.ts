import type { JobRunner } from '#jobs/runner.js';
import type { JobHandler, JobRunnerOptions } from '#jobs/types.js';

// Types des exécuteurs de jobs de `serve`. Le code est dans serve-lanes.ts.

export interface JobLanesOptions
  extends Pick<JobRunnerOptions, 'db' | 'clock' | 'logger' | 'unlimitedRetryKinds' | 'priorityKinds'> {
  /** Jobs de l'exécuteur principal (publication, vérification, flux) ; jamais pipeline.run. */
  main: JobRunnerOptions['handlers'];
  /** Traitement de pipeline.run, sur son propre exécuteur. */
  pipeline: JobHandler;
  /** Antivirus prêt (limites de clamd vérifiées, canari réussi) : sinon les paquets attendent en file (SEC-14). */
  pipelineReady: () => boolean;
}

export interface JobLanes {
  jobs: JobRunner;
  pipelineJobs: JobRunner;
}
