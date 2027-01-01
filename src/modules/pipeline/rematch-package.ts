import { insertDecision } from '#db/repos/decisions.js';
import { insertFindings } from '#db/repos/findings.js';
import type { NewFinding } from '#db/repos/findings.types.js';
import { findPackageById } from '#db/repos/packages.js';
import { insertPolicyMatches, policyMatchesOf } from '#db/repos/policy-matches.js';
import {
  clearEscalation,
  closeFailure,
  firstSeenByVulnerability,
  latestPolicyRun,
  latestPolicyVerdict,
  saveEscalation,
} from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { countRematchRetirementsSince, recordRematchRetirement } from '#db/repos/rematch-retirements.js';
import { latestFindings } from '#db/repos/review.js';
import type { FindingRow } from '#db/repos/review.types.js';
import { insertScanRun } from '#db/repos/scans.js';
import { type Tx, tx } from '#db/tx.js';
import type { PolicyVerdict, RematchAction } from '#domain/policy.types.js';
import { hasRetireMotive, unacceptedCouples } from '#domain/policy-couples.js';
import type { PolicyCouple } from '#domain/policy-couples.types.js';
import { decisionOf, findingRows } from './policy-decision.js';
import { policySummary } from './policy-summary.js';
import type { EscalatedVerdict, RematchDeps, RematchEscalation, RematchPackageOutcome } from './rematch.types.js';
import { evaluateCandidate, listedCouples, listedRules } from './rematch-evaluation.js';
import type { RematchEvaluation, RematchPackageOptions, RematchRecorded } from './rematch-package.types.js';
import type { DecisionInput } from './transition.types.js';

// Re-matching d'un paquet approuvé (docs/04 §5), partie transactionnelle : nouveaux constats, évaluation et
// ses couples, état de l'aggravation, décision et audit (invariant 9), retrait éventuel.
//
// Aggravation : un couple de niveau revue ou blocage que l'évaluation acceptée à l'approbation ne couvre pas
// (policy-couples.ts), même au verdict déjà accepté. Elle n'est notifiée qu'une fois, au passage où le couple
// apparaît (non couvert non plus par l'évaluation précédente). Sous `retire`, le paquet est retiré si l'un des
// couples non acceptés est un motif de retrait (certain, hors fin de vie) et que le plafond du passage le
// permet ; sinon l'aggravation est notifiée.
//
// Dédoublonnage, pour qu'un passage sans changement n'écrive rien : une analyse `grype` (et ses constats)
// n'est écrite que si les constats diffèrent des derniers enregistrés, une évaluation `policy` que si son
// résumé ou ses couples diffèrent, une décision que si le verdict diffère du dernier verdict de politique.

const ACTOR = 'system';
/** Audits qui ouvrent et ferment une série d'échecs du re-matching d'un paquet. */
export const REMATCH_FAILED_ACTION = 'pkg.rematch_failed';
export const REMATCH_RECOVERED_ACTION = 'pkg.rematch_recovered';
/** Fenêtre glissante du plafond de retraits automatiques. */
export const REMATCH_RETIREMENT_WINDOW_MS = 24 * 3_600_000;

/** Empreinte d'un constat : tout ce qui change son sens pour la politique ou le relecteur. */
function findingKey(finding: Omit<FindingRow, 'fixVersions'>, fixVersions: string | null): string {
  const { vulnId, severity, cvss, epss, epssPercentile, inKev, fixState } = finding;
  return JSON.stringify([vulnId, severity, cvss, epss, epssPercentile, inKev, fixState, fixVersions]);
}

function sameFindings(recorded: readonly FindingRow[], rows: readonly NewFinding[]): boolean {
  const before = recorded.map((row) => findingKey(row, row.fixVersions)).sort();
  const after = rows.map((row) => findingKey(row, JSON.stringify(row.fixVersions))).sort();
  return before.length === after.length && before.every((key, index) => key === after[index]);
}

/** Empreinte d'un ensemble de couples, indépendante de leur ordre. */
function couplesKey(couples: readonly PolicyCouple[]): string {
  return JSON.stringify(couples.map((couple) => JSON.stringify(couple)).sort());
}

function asEscalated(verdict: PolicyVerdict): EscalatedVerdict | undefined {
  if (verdict === 'review' || verdict === 'block') return verdict;
  return undefined;
}

class PackageRematch {
  readonly #deps: RematchDeps;
  readonly #input: RematchEvaluation;
  readonly #t: Tx;

  constructor(deps: RematchDeps, input: RematchEvaluation, t: Tx) {
    this.#deps = deps;
    this.#input = input;
    this.#t = t;
  }

  /** Nouvelle analyse `grype` et ses constats, seulement s'ils diffèrent des derniers enregistrés. */
  writeFindings(): void {
    const { candidate, grype, startedAt, now } = this.#input;
    const scanRunId = this.#deps.newId();
    const firstSeen = firstSeenByVulnerability(this.#t, candidate.id);
    const context = { scanRunId, packageId: candidate.id, firstSeen: (vulnId: string) => firstSeen.get(vulnId) ?? now };
    const rows = findingRows(grype.findings, context);
    if (sameFindings(latestFindings(this.#t, candidate.id), rows)) return;
    const { report } = grype;
    const dbVersion = `${report.database.schemaVersion}@${report.database.builtAt.toISOString()}`;
    const summary = { findings: report.findings.length, distroEndOfLife: report.distroEndOfLife, rematch: true };
    const fields = { scannerVersion: report.scannerVersion, dbVersion, summary };
    insertScanRun(this.#t, this.#scanRun(scanRunId, 'grype', startedAt, fields));
    insertFindings(this.#t, rows);
  }

  /** Nouvelle évaluation `policy` et ses couples (relus par la revue et par le passage suivant), si elle a changé. */
  writeEvaluation(recorded: RematchRecorded): void {
    const { evaluation, couples, now } = this.#input;
    const summary = policySummary(evaluation);
    const isSameSummary = recorded.latestRun?.summary === JSON.stringify(summary);
    const isSameCouples = recorded.latestCouples !== null && couplesKey(recorded.latestCouples) === couplesKey(couples);
    if (isSameSummary && isSameCouples) return;
    const scanRunId = this.#deps.newId();
    insertScanRun(this.#t, this.#scanRun(scanRunId, 'policy', now, { scannerVersion: null, dbVersion: null, summary }));
    insertPolicyMatches(this.#t, scanRunId, couples);
  }

  /** Aggravation en cours (rapport) : enregistrée tant que des couples ne sont pas acceptés. */
  writeEscalationState(): void {
    const { candidate, evaluation, unaccepted, now } = this.#input;
    const verdict = asEscalated(evaluation.verdict);
    if (unaccepted.length === 0 || verdict === undefined) {
      clearEscalation(this.#t, candidate.id);
      return;
    }
    const state = { packageId: candidate.id, verdict, escalatedAt: now };
    saveEscalation(this.#t, { ...state, unaccepted: JSON.stringify(listedCouples(unaccepted)) });
  }

  decide(recorded: RematchRecorded, action: RematchAction, options: RematchPackageOptions): RematchPackageOutcome {
    const { evaluation, unaccepted } = this.#input;
    const next = evaluation.verdict;
    const from = recorded.latestVerdict;
    // Un couple non accepté est de niveau revue ou blocage, et le verdict est celui de la plus sévère.
    const escalated = asEscalated(next);
    const isRetireDue = escalated !== undefined && action === 'retire' && hasRetireMotive(unaccepted);
    if (isRetireDue && this.#canRetire(options)) return this.#escalate(from, escalated, 'retire', unaccepted, false);
    // Retrait retenu par le plafond : notifié comme toute aggravation, une fois, au passage où son couple
    // apparaît ; le paquet reste en attente de retrait jusqu'à ce que la fenêtre le permette.
    const fresh = unacceptedCouples(unaccepted, recorded.latestCouples);
    if (escalated !== undefined && fresh.length > 0)
      return this.#escalate(from, escalated, 'notify', fresh, isRetireDue);
    if (next === from) return { status: 'unchanged' };
    this.#insertDecision();
    this.#audit('pkg.rematch_verdict', { from, to: next, rule: this.#decision().ruleId ?? null });
    return { status: 'changed', verdict: next };
  }

  /** Plafond des retraits automatiques, compté en base sur la fenêtre glissante : rejeux et passages compris. */
  #canRetire(options: RematchPackageOptions): boolean {
    const since = this.#input.now - REMATCH_RETIREMENT_WINDOW_MS;
    return countRematchRetirementsSince(this.#t, since) < options.maxRetirements;
  }

  /** Fin d'une série d'échecs : le paquet est de nouveau réévalué. */
  recordRecovery(): void {
    closeFailure(this.#t, this.#input.candidate.id);
    this.#audit(REMATCH_RECOVERED_ACTION, { reason: 'rematched' });
  }

  #escalate(
    from: PolicyVerdict | null,
    to: EscalatedVerdict,
    action: RematchAction,
    motives: readonly PolicyCouple[],
    retireCapped: boolean,
  ): RematchPackageOutcome {
    const { candidate, evaluation, now } = this.#input;
    const decision = this.#decision();
    if (action === 'retire') {
      // La transition `rematch_retire` du retrait insère elle-même la décision (docs/04 §1).
      const request = { packageId: candidate.id, now, decision: { ...decision, verdict: to } };
      this.#deps.retirement?.retirer.retire(this.#t, request);
      recordRematchRetirement(this.#t, candidate.id, now);
    } else if (to !== from) {
      this.#insertDecision();
    }
    const { id: packageId, repoName, name, version, arch } = candidate;
    const unaccepted = listedCouples(motives);
    const rules = listedRules(evaluation);
    const escalation: RematchEscalation = {
      packageId,
      repoName,
      name,
      version,
      arch,
      from,
      to,
      action,
      retireCapped,
      unaccepted,
      rules,
    };
    const rule = decision.ruleId ?? null;
    this.#audit('pkg.rematch_escalated', { from, to, action, retireCapped, rule, unaccepted, rules });
    return { status: 'escalated', escalation };
  }

  #decision(): DecisionInput {
    const decision = decisionOf(this.#input.evaluation);
    return { ...decision, reason: `re-matching, ${decision.reason}` };
  }

  #insertDecision(): void {
    const { candidate, now } = this.#input;
    const decision = this.#decision();
    insertDecision(this.#t, {
      id: this.#deps.newId(),
      packageId: candidate.id,
      verdict: decision.verdict,
      source: 'policy',
      ruleId: decision.ruleId ?? null,
      actor: null,
      reason: decision.reason,
      now,
    });
  }

  #audit(action: string, details: Record<string, unknown>): void {
    const { candidate, now } = this.#input;
    this.#deps.recorder.record(this.#t, { at: now, actor: ACTOR, ip: null, action, target: candidate.id, details });
  }

  #scanRun(
    id: string,
    scanner: 'grype' | 'policy',
    startedAt: number,
    fields: { scannerVersion: string | null; dbVersion: string | null; summary: Record<string, unknown> },
  ) {
    const { candidate, now } = this.#input;
    return { id, packageId: candidate.id, scanner, status: 'pass' as const, startedAt, finishedAt: now, ...fields };
  }
}

/**
 * Vrai si le paquet est toujours dans l'état évalué : approuvé, sans nouvelle approbation depuis la lecture
 * (retiré puis réapprouvé pendant l'analyse), et daté strictement après son approbation (une évaluation datée
 * de `updated_at` ou avant passerait pour celle acceptée à l'approbation).
 */
function isStillEvaluated(t: Tx, input: RematchEvaluation): boolean {
  const pkg = findPackageById(t, input.candidate.id);
  if (pkg?.state !== 'approved') return false;
  if (pkg.updatedAt !== input.candidate.updatedAt) return false;
  return input.now > pkg.updatedAt;
}

function recordedState(t: Tx, packageId: string): RematchRecorded {
  const latestRun = latestPolicyRun(t, packageId);
  let latestCouples: PolicyCouple[] | null = null;
  if (latestRun !== undefined) latestCouples = policyMatchesOf(t, latestRun.id);
  return { latestVerdict: latestPolicyVerdict(t, packageId), latestRun, latestCouples };
}

/**
 * Réanalyse un paquet approuvé. Une erreur (analyse, politique illisible, retrait refusé) remonte et annule
 * tout ce que le paquet aurait écrit : son état ne change pas et le passage suivant le reprendra.
 */
export async function rematchPackage(
  deps: RematchDeps,
  candidate: RematchCandidate,
  options: RematchPackageOptions,
  signal?: AbortSignal,
): Promise<RematchPackageOutcome> {
  const input = await evaluateCandidate(deps, candidate, signal);
  const action = deps.retirement?.actionFor(input.policy, candidate.repoName) ?? 'notify';
  return tx(deps.db, (t) => {
    if (!isStillEvaluated(t, input)) return { status: 'skipped' };
    const rematch = new PackageRematch(deps, input, t);
    const recorded = recordedState(t, candidate.id);
    if (options.isFailing) rematch.recordRecovery();
    rematch.writeFindings();
    rematch.writeEvaluation(recorded);
    rematch.writeEscalationState();
    return rematch.decide(recorded, action, options);
  });
}
