import { z } from 'zod';
import type { PolicyEvaluation } from '#domain/policy.types.js';
import type { ReviewRule } from './policy-summary.types.js';

// Résumé de la politique dans le scan_run `policy` (docs/04 §4) : écrit par le pipeline, relu par la file de
// revue. Une règle peut viser des milliers de vulnérabilités : seules les MAX_LISTED_VULNS premières sont
// listées, avec le total. Un résumé illisible est rendu comme tel (null) : une liste vide ferait croire au
// relecteur qu'aucune règle ne s'est déclenchée.

export const MAX_LISTED_VULNS = 1000;
/** Au-delà de ce qu'une évaluation peut déclencher : 256 règles du document, règles intégrées et défaut. */
const MAX_RULES = 512;
/** Longueur d'identifiant de vulnérabilité admise à l'analyse (grype-output.ts). */
const MAX_VULN_ID = 128;

const summarySchema = z.object({
  triggered: z
    .array(
      z.object({
        ruleId: z.string().max(64),
        vulnIds: z.array(z.string().max(MAX_VULN_ID)).max(MAX_LISTED_VULNS),
        vulnCount: z.number().int().nonnegative().optional(),
      }),
    )
    .max(MAX_RULES),
});

/** Contenu du scan_run `policy` : verdict et règles, vulnérabilités bornées. */
export function policySummary(evaluation: PolicyEvaluation): { verdict: string; triggered: ReviewRule[] } {
  const triggered = evaluation.triggered.map((rule) => ({
    ruleId: rule.ruleId,
    vulnIds: rule.vulnIds.slice(0, MAX_LISTED_VULNS),
    vulnCount: rule.vulnIds.length,
  }));
  return { verdict: evaluation.verdict, triggered };
}

/** Règles du résumé relu ; null si le résumé est absent ou illisible. */
export function reviewRules(raw: string | undefined): ReviewRule[] | null {
  if (raw === undefined) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  const result = summarySchema.safeParse(parsed);
  if (!result.success) return null;
  return result.data.triggered.map((rule) => ({
    ruleId: rule.ruleId,
    vulnIds: rule.vulnIds,
    vulnCount: rule.vulnCount ?? rule.vulnIds.length,
  }));
}
