import { insertDecision } from '#db/repos/decisions.js';
import { insertFindings } from '#db/repos/findings.js';
import type { NewFinding } from '#db/repos/findings.types.js';
import { findPackageById } from '#db/repos/packages.js';
import {
  acceptedPolicySummary,
  firstSeenByVulnerability,
  latestPolicyVerdict,
  REMATCH_RECOVERED_ACTION,
} from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { latestFindings, latestScanSummary } from '#db/repos/review.js';
import type { FindingRow } from '#db/repos/review.types.js';
import { insertScanRun } from '#db/repos/scans.js';
import { listActiveWaivers } from '#db/repos/waivers.js';
import { type Tx, tx } from '#db/tx.js';
import { evaluateRules, evaluationOf } from '#domain/policy.js';
import type {
  PolicyDocument,
  PolicyEvaluation,
  PolicyVerdict,
  RematchAction,
  RuleMatch,
  TriggeredRule,
} from '#domain/policy.types.js';
import { hasCertainMotive, unacceptedRules } from '#domain/rematch.js';
import type { SbomPackage } from '#scan/sbom.types.js';
import { decisionOf, findingRows } from './policy-decision.js';
import { currentPolicy } from './policy-store.js';
import { policySummary, reviewRules } from './policy-summary.js';
import type { ReviewRule } from './policy-summary.types.js';
import type { EscalatedVerdict, RematchDeps, RematchEscalation, RematchPackageOutcome } from './rematch.types.js';
import { rematchFacts } from './rematch-facts.js';
import { grypeStep } from './scan-steps.js';
import type { GrypeOutcome } from './scan-steps.types.js';
import type { DecisionInput } from './transition.types.js';

// Re-matching d'un paquet approuvé (docs/04 §5) : SBOM régénéré depuis sa ligne en base (aucun binaire relu),
// analyse Grype, enrichissement KEV/EPSS, réévaluation de la politique, puis une seule transaction : nouveaux
// constats, résumé de politique, décision et audit (invariant 9), retrait éventuel.
//
// Aggravation : un couple règle-vulnérabilité de niveau revue ou blocage absent de l'évaluation acceptée à
// l'approbation (unacceptedRules), même au verdict déjà accepté : un paquet approuvé en revue pour ses scripts
// mainteneur est aggravé par une nouvelle CVE critique. Elle n'est notifiée qu'une fois, au passage où ce couple
// apparaît (absent aussi de l'évaluation précédente) ; sous `retire`, le paquet est retiré si l'un de ces
// couples est établi par un fait connu (hasCertainMotive), sinon l'aggravation présumée est notifiée.
//
// Dédoublonnage, pour qu'un passage sans changement n'écrive rien : une analyse `grype` (et ses constats)
// n'est écrite que si les constats diffèrent des derniers enregistrés, un résumé `policy` que s'il diffère du
// dernier, une décision que si le verdict diffère du dernier verdict de politique.

const ACTOR = 'system';
/** Bornes de l'audit : règles et vulnérabilités listées, avec le total exact. */
const MAX_AUDITED_RULES = 16;
const MAX_AUDITED_VULNS = 10;

/** Champs du SBOM lus en base, validés par le parseur du format à la réception. */
function sbomPackage(candidate: RematchCandidate): SbomPackage {
  let pkg: SbomPackage = {
    format: candidate.format,
    name: candidate.name,
    version: candidate.version,
    arch: candidate.arch,
  };
  if (candidate.sourceName !== null) pkg = { ...pkg, sourceName: candidate.sourceName };
  if (candidate.sourceVersion !== null) pkg = { ...pkg, sourceVersion: candidate.sourceVersion };
  return pkg;
}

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

function asEscalated(verdict: PolicyVerdict): EscalatedVerdict | undefined {
  if (verdict === 'review' || verdict === 'block') return verdict;
  return undefined;
}

function auditedRules(rules: readonly TriggeredRule[]): ReviewRule[] {
  return rules.slice(0, MAX_AUDITED_RULES).map((rule) => ({
    ruleId: rule.ruleId,
    vulnIds: rule.vulnIds.slice(0, MAX_AUDITED_VULNS),
    vulnCount: rule.vulnIds.length,
  }));
}

interface Evaluated {
  readonly candidate: RematchCandidate;
  readonly policy: PolicyDocument;
  readonly grype: GrypeOutcome;
  readonly evaluation: PolicyEvaluation;
  /** Couples de niveau revue ou blocage absents de l'évaluation acceptée à l'approbation. */
  readonly unaccepted: readonly RuleMatch[];
  /** L'un d'eux est établi par un fait connu : condition d'un retrait automatique. */
  readonly isCertain: boolean;
  readonly startedAt: number;
  readonly now: number;
}

/** Ce que la transaction relit avant de décider. */
interface Recorded {
  readonly latestVerdict: PolicyVerdict | null;
  /** Règles de l'évaluation précédente (null : résumé absent ou illisible). */
  readonly latestRules: readonly ReviewRule[] | null;
}

class PackageRematch {
  readonly #deps: RematchDeps;
  readonly #input: Evaluated;
  readonly #t: Tx;

  constructor(deps: RematchDeps, input: Evaluated, t: Tx) {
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

  /**
   * Nouveau résumé `policy` (relu par la revue, par le passage suivant et par le rapport), s'il a changé. Les
   * couples non acceptés n'y figurent que s'il y en a : sans eux, le résumé reste celui de l'admission.
   */
  writePolicySummary(): void {
    const { candidate, evaluation, unaccepted, now } = this.#input;
    let summary: Record<string, unknown> = policySummary(evaluation);
    if (unaccepted.length > 0) summary = { ...summary, rematch: { unaccepted: auditedRules(unaccepted) } };
    if (latestScanSummary(this.#t, candidate.id, 'policy') === JSON.stringify(summary)) return;
    const fields = { scannerVersion: null, dbVersion: null, summary };
    insertScanRun(this.#t, this.#scanRun(this.#deps.newId(), 'policy', now, fields));
  }

  decide(recorded: Recorded, action: RematchAction): RematchPackageOutcome {
    const { evaluation, unaccepted } = this.#input;
    const next = evaluation.verdict;
    // Une règle non acceptée est de niveau revue ou blocage, et le verdict est celui de la plus sévère.
    const escalated = asEscalated(next);
    if (escalated !== undefined && this.#input.isCertain && action === 'retire') {
      return this.#escalate(recorded.latestVerdict, escalated, 'retire', unaccepted);
    }
    const fresh = unacceptedRules(unaccepted, recorded.latestRules);
    if (escalated !== undefined && fresh.length > 0) {
      return this.#escalate(recorded.latestVerdict, escalated, 'notify', fresh);
    }
    if (next === recorded.latestVerdict) return { status: 'unchanged' };
    this.#insertDecision();
    const rule = this.#decision().ruleId ?? null;
    this.#audit('pkg.rematch_verdict', { from: recorded.latestVerdict, to: next, rule });
    return { status: 'changed', verdict: next };
  }

  /** Fin d'une série d'échecs : le paquet est de nouveau réévalué. */
  recordRecovery(): void {
    this.#audit(REMATCH_RECOVERED_ACTION, {});
  }

  #escalate(
    from: PolicyVerdict | null,
    to: EscalatedVerdict,
    action: RematchAction,
    motives: readonly RuleMatch[],
  ): RematchPackageOutcome {
    const { candidate, evaluation, now } = this.#input;
    const decision = this.#decision();
    if (action === 'retire') {
      // La transition `rematch_retire` du retrait insère elle-même la décision (docs/04 §1).
      this.#deps.retirement?.retirer.retire(this.#t, {
        packageId: candidate.id,
        now,
        decision: { ...decision, verdict: to },
      });
    } else if (to !== from) {
      this.#insertDecision();
    }
    const escalation: RematchEscalation = {
      packageId: candidate.id,
      repoName: candidate.repoName,
      name: candidate.name,
      version: candidate.version,
      arch: candidate.arch,
      from,
      to,
      action,
      unaccepted: auditedRules(motives),
      rules: auditedRules(evaluation.triggered),
    };
    const { unaccepted, rules } = escalation;
    this.#audit('pkg.rematch_escalated', { from, to, action, rule: decision.ruleId ?? null, unaccepted, rules });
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

async function evaluateCandidate(
  deps: RematchDeps,
  candidate: RematchCandidate,
  signal: AbortSignal | undefined,
): Promise<Evaluated> {
  const startedAt = deps.clock.now().getTime();
  const grype = await grypeStep(deps, sbomPackage(candidate), candidate.distro, signal);
  const now = deps.clock.now().getTime();
  const policy = currentPolicy(deps.db);
  const accepted = reviewRules(acceptedPolicySummary(deps.db, candidate.id));
  const facts = rematchFacts(deps.db, candidate, accepted, grype.report.distroEndOfLife);
  const findings = grype.findings.map((finding) => finding.policy);
  const matches = evaluateRules(policy, findings, facts, listActiveWaivers(deps.db, now), now);
  const evaluation = evaluationOf(matches);
  const unaccepted = unacceptedRules(matches, accepted);
  const isCertain = hasCertainMotive(unaccepted, facts);
  return { candidate, policy, grype, evaluation, unaccepted, isCertain, startedAt, now };
}

/**
 * Vrai si le paquet est toujours dans l'état évalué : approuvé, sans nouvelle approbation depuis la lecture
 * (retiré puis réapprouvé pendant l'analyse), et sans recul de l'horloge (une décision datée d'avant
 * `updated_at` passerait pour acceptée à l'approbation).
 */
function isStillEvaluated(t: Tx, input: Evaluated): boolean {
  const pkg = findPackageById(t, input.candidate.id);
  if (pkg?.state !== 'approved') return false;
  if (pkg.updatedAt !== input.candidate.updatedAt) return false;
  return input.now >= pkg.updatedAt;
}

/**
 * Réanalyse un paquet approuvé. Une erreur (analyse, politique illisible, retrait refusé) remonte et annule
 * tout ce que le paquet aurait écrit : son état ne change pas et le passage suivant le reprendra. `isFailing` :
 * une série d'échecs est ouverte pour ce paquet, qu'un passage réussi ferme (audit `pkg.rematch_recovered`).
 */
export async function rematchPackage(
  deps: RematchDeps,
  candidate: RematchCandidate,
  isFailing: boolean,
  signal?: AbortSignal,
): Promise<RematchPackageOutcome> {
  const input = await evaluateCandidate(deps, candidate, signal);
  const action = deps.retirement?.actionFor(input.policy, candidate.repoName) ?? 'notify';
  return tx(deps.db, (t) => {
    if (!isStillEvaluated(t, input)) return { status: 'skipped' };
    const rematch = new PackageRematch(deps, input, t);
    const recorded: Recorded = {
      latestVerdict: latestPolicyVerdict(t, candidate.id),
      latestRules: reviewRules(latestScanSummary(t, candidate.id, 'policy')),
    };
    if (isFailing) rematch.recordRecovery();
    rematch.writeFindings();
    rematch.writePolicySummary();
    return rematch.decide(recorded, action);
  });
}
