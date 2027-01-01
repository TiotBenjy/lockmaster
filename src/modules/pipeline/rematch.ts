import { z } from 'zod';
import { feedState } from '#db/repos/feeds.js';
import { enqueueJob, jobPayloadsBetween } from '#db/repos/jobs.js';
import {
  clearEscalation,
  closeFailure,
  listRematchCandidates,
  openFailure,
  openFailureIds,
  staleRematchStates,
} from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { pruneRematchRetirements } from '#db/repos/rematch-retirements.js';
import { type Tx, tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { FormatError } from '#formats/common/errors.js';
import { lastDailyOccurrence } from '#jobs/daily.js';
import type { JobHandler } from '#jobs/types.js';
import { GRYPE_FEED_NAME } from '#scan/grype-database.js';
import type {
  RematchDeps,
  RematchFailure,
  RematchPackageOutcome,
  RematchScheduleOptions,
  RematchSummary,
} from './rematch.types.js';
import {
  REMATCH_FAILED_ACTION,
  REMATCH_RECOVERED_ACTION,
  REMATCH_RETIREMENT_WINDOW_MS,
  rematchPackage,
} from './rematch-package.js';

// Job `cve.rematch` (docs/04 §5) : chaque paquet approuvé est réanalysé à son tour (rematch-package.ts). Il suit
// la mise à jour des bases, réussie ou non : mis en file par `grype.db_update`, ou, sans mise à jour en ligne de
// la base Grype, à la fin de `feeds.refresh`, une fois par cycle quotidien et par base Grype installée
// (createRematchSchedule). Son exécuteur ne traite que lui, et l'analyseur est partagé avec le pipeline (une
// analyse Grype à la fois) : il ne retarde ni publication ni retrait. L'échec d'un paquet est
// journalisé, compté et audité dans le bilan, sans arrêter les autres ni changer l'état du paquet ; le job reste
// rejouable (un passage sans changement n'écrit rien).
//
// Un paquet qui échoue à chaque passage n'est plus réévalué : une aggravation pourrait s'y cacher. Le premier
// échec d'une série est donc audité pour ce paquet (`pkg.rematch_failed`) et signalé à l'observateur, et le
// paquet reste listé (listRematchFailures) jusqu'au passage réussi qui ferme la série. Une panne de
// l'environnement (analyseur ou base absents) qu'aucun paquet n'a franchie n'ouvre pas de série par paquet :
// le bilan `cve.rematch` la signale déjà.

export const REMATCH_JOB_KIND = 'cve.rematch';
const ACTOR = 'system';
/** Paquets en échec listés dans le bilan audité (le nombre total est toujours exact). */
const MAX_LISTED_FAILURES = 20;
/**
 * Retraits automatiques au plus sur 24 heures glissantes, par défaut : une vague d'aggravations (vraie, ou
 * provoquée par une base altérée) ne vide pas le catalogue en une nuit. Au-delà, les aggravations sont
 * notifiées, et les retraits restants reprennent quand la fenêtre le permet.
 */
export const REMATCH_MAX_RETIREMENTS = 10;
/**
 * Passages automatiques au plus par cycle quotidien, quelle que soit la base : une source qui annoncerait une
 * base plus récente à chaque tentative rejouée (l'anti-retour n'exige qu'une date au moins égale) ne relance pas
 * l'analyse du catalogue une cinquantaine de fois par jour. Trois laissent place au passage du cycle, à celui
 * d'une base installée après un premier échec et à un passage hors cycle.
 */
export const REMATCH_MAX_RUNS_PER_CYCLE = 3;
/** Échecs qui tiennent à l'environnement de l'analyseur, et non au paquet analysé. */
const ENVIRONMENT_CODES: ReadonlySet<string> = new Set([
  'GRYPE_UNAVAILABLE',
  'GRYPE_TIMEOUT',
  'GRYPE_CONFIG_INVALID',
  'GRYPE_DB_MISSING',
  'GRYPE_DB_STALE',
  'GRYPE_DB_INVALID',
  'GRYPE_DB_LAYOUT_INVALID',
  'GRYPE_DB_STATE_INVALID',
  'GRYPE_DB_ROLLBACK',
]);

/**
 * Charge utile d'un passage : version de la base Grype installée à sa mise en file (`feed_state`, null sans
 * mise à jour en ligne). Le passage tourne sur cette base ou sur une plus récente (l'anti-retour interdit de
 * revenir en arrière).
 */
const rematchPayloadSchema = z.object({ grypeDb: z.string().nullable() });

/** Cycle quotidien en cours : de la dernière occurrence de `refresh_at` à maintenant. */
interface RematchCycle {
  readonly start: number;
  readonly now: number;
}

/** Met le job en file ; un seul attend à la fois (clé de déduplication). */
export function enqueueRematch(
  t: Tx,
  request: { id: string; now: number; createdBy: string | null; grypeDb: string | null },
): boolean {
  return enqueueJob(t, {
    id: request.id,
    kind: REMATCH_JOB_KIND,
    payload: { grypeDb: request.grypeDb },
    dedupeKey: REMATCH_JOB_KIND,
    runAfter: request.now,
    createdBy: request.createdBy,
  });
}

/**
 * Vrai si un passage du cycle en cours, quel que soit son état, couvre la base `grypeDb` : mis en file alors
 * qu'elle était déjà installée. Un passage de charge utile illisible (antérieur à ce champ) n'en couvre aucune,
 * un passage daté du futur (horloge revenue en arrière) non plus.
 */
function isBaseCovered(cyclePayloads: readonly Record<string, unknown>[], grypeDb: string | null): boolean {
  return cyclePayloads.some((payload) => {
    const parsed = rematchPayloadSchema.safeParse(payload);
    return parsed.success && parsed.data.grypeDb === grypeDb;
  });
}

/** Issue d'une demande de mise en file ; `pending` : un passage attend déjà (clé de déduplication). */
type ScheduleOutcome = 'queued' | 'pending' | 'covered' | 'capped';

/** Met un passage en file dans la transaction, sauf si la base est couverte ou le plafond du cycle atteint. */
function scheduleInCycle(t: Tx, cycle: RematchCycle, id: string): ScheduleOutcome {
  const grypeDb = feedState(t, GRYPE_FEED_NAME)?.version ?? null;
  const cyclePayloads = jobPayloadsBetween(t, REMATCH_JOB_KIND, cycle.start, cycle.now);
  if (isBaseCovered(cyclePayloads, grypeDb)) return 'covered';
  if (cyclePayloads.length >= REMATCH_MAX_RUNS_PER_CYCLE) return 'capped';
  const queued = enqueueRematch(t, { id, now: cycle.now, createdBy: null, grypeDb });
  if (queued) return 'queued';
  return 'pending';
}

/**
 * Mise en file pour les jobs qui le précèdent (grype.db_update, feeds.refresh) : rien si un passage du cycle
 * en cours couvre déjà la base Grype installée. Le cycle commence à la dernière occurrence de `refresh_at` :
 * les tentatives rejouées de grype.db_update et de feeds.refresh (jusqu'à une cinquantaine sur une dizaine
 * d'heures) ne relancent pas l'analyse du catalogue, un passage hors cycle (démarrage sans base) ne fait pas
 * sauter celui du lendemain, et une nouvelle base installée après un passage sur l'ancienne en obtient un,
 * dans la limite de REMATCH_MAX_RUNS_PER_CYCLE passages par cycle.
 */
export function createRematchSchedule(options: RematchScheduleOptions): { enqueue(): void } {
  return {
    enqueue() {
      const now = options.clock.now();
      const cycle: RematchCycle = { start: lastDailyOccurrence(now, options.cycleAt), now: now.getTime() };
      const id = options.newId();
      const outcome = tx(options.db, (t) => scheduleInCycle(t, cycle, id));
      if (outcome === 'capped') {
        options.logger.warn({ event: 'cve.rematch.cycle_capped', max: REMATCH_MAX_RUNS_PER_CYCLE });
      }
      if (outcome === 'queued') options.notify();
    },
  };
}

function codeOf(error: unknown): string {
  if (error instanceof LockmasterError || error instanceof FormatError) return error.code;
  return 'REMATCH_FAILED';
}

function emptySummary(): RematchSummary {
  return { checked: 0, changed: 0, escalated: 0, retired: 0, retireCapped: 0, skipped: 0, failed: 0, failures: [] };
}

function count(summary: RematchSummary, outcome: RematchPackageOutcome): void {
  if (outcome.status === 'skipped') {
    summary.skipped++;
    return;
  }
  summary.checked++;
  if (outcome.status === 'changed') summary.changed++;
  if (outcome.status !== 'escalated') return;
  summary.escalated++;
  if (outcome.escalation.action === 'retire') summary.retired++;
  if (outcome.escalation.retireCapped) summary.retireCapped++;
}

/** Journal, réveil des jobs et observateur, après validation : une erreur n'y change plus rien d'écrit. */
function reportEscalation(deps: RematchDeps, outcome: RematchPackageOutcome): void {
  if (outcome.status !== 'escalated') return;
  const { escalation } = outcome;
  const { packageId, repoName, from, to, action, retireCapped } = escalation;
  deps.logger.warn({ event: 'cve.rematch.escalated', packageId, repo: repoName, from, to, action });
  if (retireCapped) deps.logger.warn({ event: 'cve.rematch.retire_capped', packageId, repo: repoName });
  if (action === 'retire') deps.notifyJobs();
  notifyObserver(deps, packageId, () => deps.observer?.escalated(escalation));
}

/** L'observateur (M8) est appelé hors transaction : sa panne est journalisée, jamais comptée comme un échec. */
function notifyObserver(deps: RematchDeps, packageId: string, call: () => void): void {
  try {
    call();
  } catch (error) {
    deps.logger.error({ event: 'cve.rematch.observer_failed', packageId, code: codeOf(error) });
  }
}

/** État d'un passage : bilan, séries d'échecs ouvertes avant lui, échecs de ce passage, plafond de retraits. */
interface RematchRun {
  readonly summary: RematchSummary;
  readonly failing: ReadonlySet<string>;
  readonly failures: RematchFailure[];
  readonly maxRetirements: number;
  succeeded: number;
}

function recordPackageFailure(deps: RematchDeps, candidate: RematchCandidate, run: RematchRun, error: unknown): void {
  const code = codeOf(error);
  const { summary } = run;
  summary.checked++;
  summary.failed++;
  if (summary.failures.length < MAX_LISTED_FAILURES) summary.failures.push({ packageId: candidate.id, code });
  const { id: packageId, repoName, name, version, arch } = candidate;
  run.failures.push({ packageId, repoName, name, version, arch, code });
  deps.logger.warn({ event: 'cve.rematch.failed', packageId, code });
}

async function rematchOne(
  deps: RematchDeps,
  candidate: RematchCandidate,
  run: RematchRun,
  signal: AbortSignal | undefined,
): Promise<void> {
  const options = { isFailing: run.failing.has(candidate.id), maxRetirements: run.maxRetirements };
  let outcome: RematchPackageOutcome;
  try {
    outcome = await rematchPackage(deps, candidate, options, signal);
  } catch (error) {
    // Arrêt du processus : le job est repris au démarrage suivant, depuis le début (rien n'est réécrit).
    if (signal?.aborted) throw error;
    recordPackageFailure(deps, candidate, run, error);
    return;
  }
  count(run.summary, outcome);
  if (outcome.status !== 'skipped') run.succeeded++;
  reportEscalation(deps, outcome);
}

/**
 * Échec propre au paquet : tout code hors environnement, ou un code d'environnement alors que d'autres paquets
 * ont été analysés dans le même passage.
 */
function isPackageFailure(failure: RematchFailure, run: RematchRun): boolean {
  if (!ENVIRONMENT_CODES.has(failure.code)) return true;
  return run.succeeded > 0;
}

/** Ouvre une série pour chaque paquet qui n'en avait pas : état et audit dans une transaction, puis observateur. */
function recordFailures(deps: RematchDeps, run: RematchRun, at: number): void {
  for (const failure of run.failures) {
    if (run.failing.has(failure.packageId)) continue;
    if (!isPackageFailure(failure, run)) continue;
    const { packageId, code } = failure;
    const entry = { at, actor: ACTOR, ip: null, action: REMATCH_FAILED_ACTION, target: packageId };
    tx(deps.db, (t) => {
      openFailure(t, { packageId, code, failedAt: at });
      deps.recorder.record(t, { ...entry, details: { code } });
    });
    notifyObserver(deps, packageId, () => deps.observer?.failed(failure));
  }
}

/**
 * Ferme les séries et efface les aggravations des paquets qui ne sont plus approuvés ; oublie les retraits
 * sortis de la fenêtre du plafond.
 */
function closeStaleStates(deps: RematchDeps): void {
  const stale = staleRematchStates(deps.db);
  const at = deps.clock.now().getTime();
  tx(deps.db, (t) => {
    pruneRematchRetirements(t, at - REMATCH_RETIREMENT_WINDOW_MS);
    for (const packageId of stale.escalations) clearEscalation(t, packageId);
    for (const packageId of stale.failures) {
      closeFailure(t, packageId);
      const entry = { at, actor: ACTOR, ip: null, action: REMATCH_RECOVERED_ACTION, target: packageId };
      deps.recorder.record(t, { ...entry, details: { reason: 'not_approved' } });
    }
  });
}

/** Réanalyse tous les paquets approuvés ; rend le bilan, journalisé et audité (`cve.rematch`). */
export async function runRematch(deps: RematchDeps, signal?: AbortSignal): Promise<RematchSummary> {
  closeStaleStates(deps);
  const run: RematchRun = {
    summary: emptySummary(),
    failing: openFailureIds(deps.db),
    failures: [],
    maxRetirements: deps.maxRetirementsPerDay ?? REMATCH_MAX_RETIREMENTS,
    succeeded: 0,
  };
  for (const candidate of listRematchCandidates(deps.db)) {
    if (signal?.aborted) throw new LockmasterError('REMATCH_ABORTED', 're-matching interrompu');
    await rematchOne(deps, candidate, run, signal);
  }
  const { summary } = run;
  const at = deps.clock.now().getTime();
  recordFailures(deps, run, at);
  const details = { ...summary };
  tx(deps.db, (t) =>
    deps.recorder.record(t, { at, actor: ACTOR, ip: null, action: 'cve.rematch', target: null, details }),
  );
  deps.logger.info({ event: 'cve.rematch.completed', ...summary });
  return summary;
}

export function rematchJobHandler(deps: RematchDeps): JobHandler {
  return async (_job, signal) => {
    await runRematch(deps, signal);
  };
}
