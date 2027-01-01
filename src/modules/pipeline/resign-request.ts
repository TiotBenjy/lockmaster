import { enqueueJob } from '#db/repos/jobs.js';
import { findPackageById } from '#db/repos/packages.js';
import { findRepositoryById } from '#db/repos/repositories.js';
import { findResignature, isResignaturePending, repositoryResigns, requestResignature } from '#db/repos/resignature.js';
import type { Tx } from '#db/tx.js';
import type { IdGenerator } from '#domain/id.js';
import type { AdmissionInput } from './admission.types.js';

// Demande de re-signature d'un RPM approuvé (docs/03 §3.4, docs/04 §2.5, SEC-25), dans la transaction de son
// approbation. Le traitement est dans resign.ts.

export const RESIGN_JOB_KIND = 'package.resign';

/** Vrai si le contenu du paquet est déjà l'artefact signé par la clé actuelle du dépôt (retrait puis retour). */
function isAlreadyResigned(t: Tx, input: AdmissionInput): boolean {
  const resignature = findResignature(t, input.packageId);
  if (resignature === undefined || isResignaturePending(resignature)) return false;
  const isCurrentContent = findPackageById(t, input.packageId)?.artifact === resignature.resigned;
  const activeKey = findRepositoryById(t, input.repoId)?.signingKey;
  return isCurrentContent && activeKey?.fingerprint === resignature.keyFingerprint;
}

/** Vrai si le paquet doit être re-signé avant d'entrer dans un canal. */
export function needsResignature(t: Tx, input: AdmissionInput): boolean {
  return repositoryResigns(t, input.repoId) && !isAlreadyResigned(t, input);
}

export function enqueueResignature(t: Tx, newId: IdGenerator, input: AdmissionInput): void {
  requestResignature(t, { packageId: input.packageId, requestedBy: input.by, now: input.now });
  enqueueJob(t, {
    id: newId(),
    kind: RESIGN_JOB_KIND,
    payload: { packageId: input.packageId },
    dedupeKey: `resign:${input.packageId}`,
    runAfter: input.now,
    createdBy: input.by,
  });
}
