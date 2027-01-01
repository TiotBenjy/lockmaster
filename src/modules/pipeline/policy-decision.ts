import type { NewFinding } from '#db/repos/findings.types.js';
import type { PolicyEvaluation } from '#domain/policy.types.js';
import { DEFAULT_RULE_ID } from '#domain/policy-values.js';
import type { EnrichedFinding } from './scan-steps.types.js';
import type { DecisionInput } from './transition.types.js';

// Ce que le pipeline et le re-matching (docs/04 §1, §5) écrivent d'une évaluation de la politique : la
// décision et sa règle déclenchante, et les constats enrichis de l'analyse CVE.

/** Décision de politique : verdict, première règle déclenchée, et la liste des règles pour le relecteur. */
export function decisionOf(evaluation: PolicyEvaluation): DecisionInput {
  const ruleIds = evaluation.triggered.map((rule) => rule.ruleId);
  // Aucune règle déclenchée : le verdict vient de `defaults.verdict`, enregistré sous la règle `default`.
  if (ruleIds.length === 0) ruleIds.push(DEFAULT_RULE_ID);
  return { verdict: evaluation.verdict, ruleId: ruleIds[0] ?? null, reason: `politique : ${ruleIds.join(', ')}` };
}

export interface FindingRowsContext {
  readonly scanRunId: string;
  readonly packageId: string;
  /** Date de première apparition de la vulnérabilité pour ce paquet. */
  readonly firstSeen: (vulnId: string) => number;
}

/** Lignes `finding` d'une analyse CVE enrichie (KEV, EPSS) : un fait inconnu reste inconnu. */
export function findingRows(findings: readonly EnrichedFinding[], context: FindingRowsContext): NewFinding[] {
  return findings.map(({ finding, policy }) => ({
    scanRunId: context.scanRunId,
    packageId: context.packageId,
    vulnId: finding.vulnId,
    severity: finding.severity,
    cvss: finding.cvss,
    epss: policy.epss,
    epssPercentile: policy.epssPercentile,
    inKev: policy.inKev,
    fixState: finding.fixState,
    fixVersions: finding.fixVersions,
    firstSeen: context.firstSeen(finding.vulnId),
  }));
}
