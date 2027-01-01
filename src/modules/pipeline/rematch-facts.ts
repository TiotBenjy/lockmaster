import { z } from 'zod';
import type { Db } from '#db/connection.js';
import { packageProvenance } from '#db/repos/policy-inputs.js';
import type { RematchCandidate } from '#db/repos/rematch.types.js';
import { latestScanSummary } from '#db/repos/review.js';
import { getSetting } from '#db/repos/settings.js';
import { LockmasterError } from '#domain/errors.js';
import type { PackageFacts } from '#domain/policy.types.js';
import { replayedIntegrityFacts } from '#domain/rematch.js';
import { SELF_APPROVAL_SETTING } from '#domain/settings.js';
import { reviewRules } from './policy-summary.js';

// Faits de la politique au re-matching (docs/04 §5), sans relire le paquet. Recalculés : provenance et
// déposant (waivers, 4 yeux), réglage mono-utilisateur, scripts mainteneur (résumé de l'analyse `format`) et fin
// de vie de la distribution (nouvelle analyse CVE). Rejouées : les autres règles intégrées, portant sur le
// contenu et sur le parc, telles que relevées à l'admission (`triggered` du dernier scan_run `policy`). Un
// résumé illisible rend ses faits inconnus : la règle se déclenche (fail closed).

const formatSummarySchema = z.object({ maintainerScripts: z.array(z.string()) });

function parsedJson(raw: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
}

/** Scripts mainteneur relevés à la validation ; null si le résumé manque ou est illisible. */
function recordedMaintainerScripts(db: Db, packageId: string): boolean | null {
  const raw = latestScanSummary(db, packageId, 'format');
  if (raw === undefined) return null;
  const summary = formatSummarySchema.safeParse(parsedJson(raw));
  if (!summary.success) return null;
  return summary.data.maintainerScripts.length > 0;
}

/** Règles déclenchées à la dernière évaluation enregistrée ; null si le résumé manque ou est illisible. */
function recordedRuleIds(db: Db, packageId: string): string[] | null {
  const rules = reviewRules(latestScanSummary(db, packageId, 'policy'));
  if (rules === null) return null;
  return rules.map((rule) => rule.ruleId);
}

export function rematchFacts(db: Db, candidate: RematchCandidate, distroEndOfLife: boolean): PackageFacts {
  const provenance = packageProvenance(db, candidate.id);
  if (provenance === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  return {
    ...replayedIntegrityFacts(recordedRuleIds(db, candidate.id)),
    repoId: candidate.repoId,
    repoName: candidate.repoName,
    name: candidate.name,
    origin: provenance.origin,
    uploadedBy: provenance.uploadedBy,
    allowSelfApproval: getSetting(db, SELF_APPROVAL_SETTING) === '1',
    hasMaintainerScripts: recordedMaintainerScripts(db, candidate.id),
    distroEndOfLife,
  };
}
