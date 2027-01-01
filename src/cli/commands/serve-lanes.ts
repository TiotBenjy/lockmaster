import { LockmasterError } from '#domain/errors.js';
import { JobRunner } from '#jobs/runner.js';
import type { JobHandler, JobRunnerOptions } from '#jobs/types.js';
import { INDEX_COST_JOB_KIND } from '#pipeline/index-cost-job.js';
import { REMATCH_JOB_KIND } from '#pipeline/rematch.js';
import { RESIGN_JOB_KIND } from '#pipeline/resign-request.js';
import { PIPELINE_JOB_KIND } from '#pipeline/run.js';
import type { JobLanes, JobLanesOptions } from './serve-lanes.types.js';

// Exécuteurs de jobs de `serve`. Chaque exécuteur traite un job à la fois : l'analyse d'un paquet
// (pipeline.run, jusqu'au délai de Grype ou de clamd) a le sien, pour qu'une publication, une vérification de
// cible ou un rafraîchissement de flux n'attende pas derrière elle. Chaque exécuteur ne reprend au démarrage
// que les jobs de ses propres types (interruptedJobs). Tant que l'antivirus n'est pas prêt (sonde des limites,
// canari SEC-14), l'exécuteur de pipeline.run ne prend aucun paquet : ils attendent en file, rien n'est conclu.

/** Un tour sur cinq au plus : en panne, les re-signatures ne ralentissent guère un lot d'analyses. */
const ANALYSES_PER_RESERVED_TURN = 4;

/**
 * Re-matching CVE (docs/04 §5) : un passage réanalyse tout le catalogue publié. Son exécuteur ne traite que lui :
 * il ne retarde ni publication ni analyse d'envoi, et l'analyseur Grype partagé les alterne.
 */
function rematchLane(options: JobLanesOptions): JobRunner {
  if (REMATCH_JOB_KIND in options.main) {
    throw new LockmasterError('JOB_LANE_INVALID', `${REMATCH_JOB_KIND} a son propre exécuteur`);
  }
  const { db, clock, logger, rematch } = options;
  if (rematch === undefined) return new JobRunner({ db, clock, logger, handlers: {} });
  return new JobRunner({ db, clock, logger, handlers: { [REMATCH_JOB_KIND]: rematch } });
}

/**
 * Analyse d'un paquet, re-signature d'un RPM approuvé (docs/04 §2.5) et recalcul des coûts d'index (§3.1) : mêmes
 * workers, même antivirus.
 */
function pipelineHandlers({ pipeline, resign, indexCosts }: JobLanesOptions): JobRunnerOptions['handlers'] {
  const handlers: Record<string, JobHandler> = { [PIPELINE_JOB_KIND]: pipeline };
  if (resign !== undefined) handlers[RESIGN_JOB_KIND] = resign;
  if (indexCosts !== undefined) handlers[INDEX_COST_JOB_KIND] = indexCosts;
  return handlers;
}

export function createJobLanes(options: JobLanesOptions): JobLanes {
  const { db, clock, logger, main, pipelineAbandoned, pipelineReady } = options;
  const { unlimitedRetryKinds = [], priorityKinds = [], promptResumeKinds = [] } = options;
  const mainRetries = { unlimitedRetryKinds, priorityKinds, promptResumeKinds };
  for (const kind of [PIPELINE_JOB_KIND, RESIGN_JOB_KIND, INDEX_COST_JOB_KIND]) {
    if (kind in main) throw new LockmasterError('JOB_LANE_INVALID', `${kind} a son propre exécuteur`);
  }
  return {
    jobs: new JobRunner({ db, clock, logger, handlers: main, ...mainRetries }),
    pipelineJobs: new JobRunner({
      db,
      clock,
      logger,
      handlers: pipelineHandlers(options),
      canClaim: pipelineReady,
      onAbandoned: pipelineAbandoned === undefined ? {} : { [PIPELINE_JOB_KIND]: pipelineAbandoned },
      // Une panne (signataire arrêté) ne doit pas laisser un paquet approuvé hors de son canal pour de bon ; un échec
      // définitif est absorbé par le job, qui met le paquet en `error`.
      // Le recalcul des coûts aussi : lui seul relit un paquet illisible, dont dépendent les entrées du canal.
      unlimitedRetryKinds: [RESIGN_JOB_KIND, INDEX_COST_JOB_KIND],
      // Une file de re-signatures en panne, rejouées sans fin, ne retarde pas l'analyse d'un nouveau paquet. Un
      // recalcul demandé passe à son tour parmi les analyses : elles ont besoin de ces coûts.
      priorityKinds: [PIPELINE_JOB_KIND, INDEX_COST_JOB_KIND],
      // Sans ce tour, un flot d'envois retiendrait un correctif RPM approuvé aussi longtemps qu'il dure.
      reservedTurn: { kinds: [RESIGN_JOB_KIND, INDEX_COST_JOB_KIND], after: ANALYSES_PER_RESERVED_TURN },
    }),
    rematchJobs: rematchLane(options),
  };
}
