import { LockmasterError } from '#domain/errors.js';
import { JobRunner } from '#jobs/runner.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import type { JobLanes, JobLanesOptions } from './serve-lanes.types.js';

// Exécuteurs de jobs de `serve`. Chaque exécuteur traite un job à la fois : l'analyse d'un paquet
// (pipeline.run, jusqu'au délai de Grype ou de clamd) a le sien, pour qu'une publication, une vérification de
// cible ou un rafraîchissement de flux n'attende pas derrière elle. Chaque exécuteur ne reprend au démarrage
// que les jobs de ses propres types (requeueRunningJobs).

export function createJobLanes(options: JobLanesOptions): JobLanes {
  const { db, clock, logger, main, pipeline, unlimitedRetryKinds } = options;
  if (PIPELINE_JOB_KIND in main) {
    throw new LockmasterError('JOB_LANE_INVALID', `${PIPELINE_JOB_KIND} a son propre exécuteur`);
  }
  return {
    jobs: new JobRunner({ db, clock, logger, handlers: main, unlimitedRetryKinds: unlimitedRetryKinds ?? [] }),
    pipelineJobs: new JobRunner({ db, clock, logger, handlers: { [PIPELINE_JOB_KIND]: pipeline } }),
  };
}
