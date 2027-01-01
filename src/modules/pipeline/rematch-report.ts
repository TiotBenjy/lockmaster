import { z } from 'zod';
import type { Db } from '#db/connection.js';
import { approvedPackageIdentities, listLatestPolicySummaries, openRematchFailures } from '#db/repos/rematch.js';
import { POLICY_VERDICTS } from '#domain/policy-values.js';
import { reviewRules } from './policy-summary.js';
import type { RematchEscalationView, RematchFailureView } from './rematch-report.types.js';

// Rapports du re-matching (docs/04 §5), en lecture seule, portée filtrée par dépôt (`canSee`) :
// - aggravations : paquets encore approuvés dont la dernière évaluation compte des couples règle-vulnérabilité
//   de niveau revue ou blocage absents de l'évaluation acceptée à l'approbation (le critère même du job, gardé
//   dans le résumé `policy` qu'il écrit). Une aggravation ensuite adoucie (CVE disparue, waiver) en sort ;
// - échecs : paquets encore approuvés dont la série d'échecs est ouverte, donc non réévalués.

const unacceptedSchema = z.object({
  verdict: z.enum(POLICY_VERDICTS),
  rematch: z.object({
    unaccepted: z
      .array(
        z.object({
          ruleId: z.string().max(64),
          vulnIds: z.array(z.string().max(128)).max(64),
          vulnCount: z.number().int().nonnegative(),
        }),
      )
      .min(1)
      .max(64),
  }),
});

function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

export function listRematchEscalations(db: Db, canSee: (repoName: string) => boolean): RematchEscalationView[] {
  const views: RematchEscalationView[] = [];
  for (const row of listLatestPolicySummaries(db)) {
    if (!canSee(row.repoName)) continue;
    const parsed = unacceptedSchema.safeParse(parseJson(row.summary));
    if (!parsed.success) continue;
    views.push({
      packageId: row.packageId,
      repo: row.repoName,
      name: row.name,
      version: row.version,
      arch: row.arch,
      verdict: parsed.data.verdict,
      escalatedAt: row.evaluatedAt,
      unaccepted: parsed.data.rematch.unaccepted,
      rules: reviewRules(row.summary),
    });
  }
  return views;
}

export function listRematchFailures(db: Db, canSee: (repoName: string) => boolean): RematchFailureView[] {
  const marks = openRematchFailures(db);
  const views: RematchFailureView[] = [];
  for (const pkg of approvedPackageIdentities(db, [...marks.keys()])) {
    const mark = marks.get(pkg.packageId);
    if (mark === undefined || !canSee(pkg.repoName)) continue;
    const { packageId, repoName, name, version, arch } = pkg;
    views.push({ packageId, repo: repoName, name, version, arch, code: mark.code, failedAt: mark.failedAt });
  }
  return views;
}
