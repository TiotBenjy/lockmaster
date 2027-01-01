import { policyMatchesOf } from '#db/repos/policy-matches.js';
import { acceptedPolicyRun } from '#db/repos/rematch.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { listActiveWaivers } from '#db/repos/waivers.js';
import { evaluateRules, evaluationOf } from '#domain/policy.js';
import { policyCouples, unacceptedCouples } from '#domain/policy-couples.js';
import type { PolicyCouple } from '#domain/policy-couples.types.js';
import type { SbomPackage } from '#scan/sbom.types.js';
import { currentPolicy } from './policy-store.js';
import { reviewRules } from './policy-summary.js';
import type { ReviewRule } from './policy-summary.types.js';
import type { RematchDeps } from './rematch.types.js';
import { rematchFacts } from './rematch-facts.js';
import type { RematchEvaluation } from './rematch-package.types.js';
import { grypeStep } from './scan-steps.js';

// Re-matching d'un paquet approuvé (docs/04 §5), partie hors transaction : SBOM régénéré depuis sa ligne en
// base (aucun binaire relu), analyse Grype, enrichissement KEV/EPSS, réévaluation de la politique et couples
// comparés à ceux de l'évaluation acceptée à l'approbation.

/** Bornes des couples listés (audit, observateur, rapport) : règles et vulnérabilités, avec le total exact. */
const MAX_LISTED_RULES = 16;
const MAX_LISTED_VULNS = 10;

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

/** Couples regroupés par règle, dans leur ordre, listes bornées et total exact. */
export function listedCouples(couples: readonly PolicyCouple[]): ReviewRule[] {
  const byRule = new Map<string, string[]>();
  for (const couple of couples) {
    const vulnIds = byRule.get(couple.ruleId) ?? [];
    if (couple.vulnId !== null) vulnIds.push(couple.vulnId);
    byRule.set(couple.ruleId, vulnIds);
  }
  return [...byRule.entries()].slice(0, MAX_LISTED_RULES).map(([ruleId, vulnIds]) => ({
    ruleId,
    vulnIds: vulnIds.slice(0, MAX_LISTED_VULNS),
    vulnCount: vulnIds.length,
  }));
}

/** Règles déclenchées, listes bornées (audit d'une aggravation). */
export function listedRules(evaluation: RematchEvaluation['evaluation']): ReviewRule[] {
  return evaluation.triggered.slice(0, MAX_LISTED_RULES).map((rule) => ({
    ruleId: rule.ruleId,
    vulnIds: rule.vulnIds.slice(0, MAX_LISTED_VULNS),
    vulnCount: rule.vulnIds.length,
  }));
}

export async function evaluateCandidate(
  deps: RematchDeps,
  candidate: RematchCandidate,
  signal: AbortSignal | undefined,
): Promise<RematchEvaluation> {
  const startedAt = deps.clock.now().getTime();
  const grype = await grypeStep(deps, sbomPackage(candidate), candidate.distro, signal);
  const now = deps.clock.now().getTime();
  const policy = currentPolicy(deps.db);
  const accepted = acceptedPolicyRun(deps.db, candidate.id);
  let acceptedCouples: PolicyCouple[] | null = null;
  let acceptedRuleIds: string[] | null = null;
  if (accepted !== undefined) {
    acceptedCouples = policyMatchesOf(deps.db, accepted.id);
    acceptedRuleIds = reviewRules(accepted.summary)?.map((rule) => rule.ruleId) ?? null;
  }
  const facts = rematchFacts(deps.db, candidate, acceptedRuleIds, grype.report.distroEndOfLife);
  const findings = grype.findings.map((finding) => finding.policy);
  const matches = evaluateRules(policy, findings, facts, listActiveWaivers(deps.db, now), now);
  const couples = policyCouples(matches, facts);
  const unaccepted = unacceptedCouples(couples, acceptedCouples);
  return { candidate, policy, grype, evaluation: evaluationOf(matches), couples, unaccepted, startedAt, now };
}
