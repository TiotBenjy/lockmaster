import type { JobRunner } from '#jobs/runner.js';
import type { JobAbandonHandler, JobHandler, JobRunnerOptions } from '#jobs/types.js';

// Types des exécuteurs de jobs de `serve`. Le code est dans serve-lanes.ts.

export interface JobLanesOptions
  extends Pick<
    JobRunnerOptions,
    'db' | 'clock' | 'logger' | 'unlimitedRetryKinds' | 'priorityKinds' | 'promptResumeKinds'
  > {
  /** Jobs de l'exécuteur principal (publication, vérification, flux) ; jamais pipeline.run ni cve.rematch. */
  main: JobRunnerOptions['handlers'];
  /** Traitement de pipeline.run, sur son propre exécuteur. */
  pipeline: JobHandler;
  /** Conclut un pipeline.run abandonné ; absent, son paquet garde l'état où l'arrêt brutal l'a laissé. */
  pipelineAbandoned?: JobAbandonHandler;
  /**
   * Traitement de package.resign, sur l'exécuteur de pipeline.run : il passe lui aussi par l'antivirus et les
   * workers d'analyse. Absent, ses jobs attendent en file.
   */
  resign?: JobHandler;
  /** Traitement de repository.index-cost, qui relit des archives dans les mêmes workers ; absent, ses jobs attendent. */
  indexCosts?: JobHandler;
  /** Antivirus prêt (limites de clamd vérifiées, canari réussi) : sinon les paquets attendent en file (SEC-14). */
  pipelineReady: () => boolean;
  /** Traitement de cve.rematch, sur son propre exécuteur (docs/04 §5) ; absent, cet exécuteur n'a rien à faire. */
  rematch?: JobHandler;
}

export interface JobLanes {
  jobs: JobRunner;
  pipelineJobs: JobRunner;
  rematchJobs: JobRunner;
}
