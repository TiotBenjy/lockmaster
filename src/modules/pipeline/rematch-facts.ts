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
import { nameAllowed } from '#domain/signing-key.js';
import type { ReviewRule } from './policy-summary.types.js';

// Faits de la politique au re-matching (docs/04 §5), sans relire le paquet. Recalculés : provenance et
// déposant (waivers, 4 yeux), réglage mono-utilisateur, scripts mainteneur (résumé de l'analyse `format`), nom
// conforme aux motifs du dépôt et fin de vie de la distribution (nouvelle analyse CVE). Rejouées : les autres
// règles intégrées, portant sur le contenu et sur le parc, telles que relevées dans l'évaluation acceptée à
// l'approbation (jamais dans celle d'un passage précédent, qui se renforcerait elle-même). Un résumé illisible
// rend ses faits inconnus : la règle se déclenche (fail closed).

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

/**
 * `accepted` : règles de l'évaluation acceptée à l'approbation (null si son résumé manque ou est illisible).
 */
export function rematchFacts(
  db: Db,
  candidate: RematchCandidate,
  accepted: readonly ReviewRule[] | null,
  distroEndOfLife: boolean,
): PackageFacts {
  const provenance = packageProvenance(db, candidate.id);
  if (provenance === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  let acceptedRuleIds: string[] | null = null;
  if (accepted !== null) acceptedRuleIds = accepted.map((rule) => rule.ruleId);
  return {
    ...replayedIntegrityFacts(acceptedRuleIds),
    nameAllowed: nameAllowed(candidate.name, candidate.allowedNames),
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
