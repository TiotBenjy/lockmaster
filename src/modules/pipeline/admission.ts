import { addChannelEntry } from '#db/repos/packages.js';
import { listChannels } from '#db/repos/repositories.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import type { IdGenerator } from '#domain/id.js';
import { enqueuePublish } from '#publish/job.js';
import type { AdmissionInput } from './admission.types.js';
import { enqueueResignature, needsResignature } from './resign-request.js';

// Entrée d'un paquet approuvé dans son canal d'entrée (docs/04 §1) : le premier canal du dépôt (celui
// qui n'est promu depuis aucun autre), puis une publication de ce canal mise en file. À appeler dans la
// transaction qui fait passer le paquet à `approved`, pour que l'un n'aille jamais sans l'autre (S8).
// Un RPM à re-signer attend d'abord sa re-signature, hors du canal (SEC-25).

/** Nom du premier canal du dépôt ; REPO_INVALID si le dépôt n'en a pas. */
export function entryChannel(t: Tx, repoId: string): { id: string; name: string } {
  const channel = listChannels(t, repoId).find((candidate) => candidate.promoteFrom === null);
  if (channel === undefined) throw new LockmasterError('REPO_INVALID', 'dépôt sans premier canal');
  return channel;
}

/** Ajoute le paquet à son canal d'entrée et met en file sa publication ; rend le nom du canal. */
export function enterEntryChannel(t: Tx, newId: IdGenerator, input: AdmissionInput): string {
  const channel = entryChannel(t, input.repoId);
  addChannelEntry(t, channel.id, input.packageId, input.by, input.now);
  enqueuePublish(t, {
    id: newId(),
    repo: input.repoName,
    channel: channel.name,
    now: input.now,
    createdBy: input.by,
  });
  return channel.name;
}

/** Admet un paquet approuvé : entrée dans le canal, ou demande de re-signature qui l'y mènera. Rend ce canal. */
export function admitToEntryChannel(t: Tx, newId: IdGenerator, input: AdmissionInput): string {
  if (!needsResignature(t, input)) return enterEntryChannel(t, newId, input);
  enqueueResignature(t, newId, input);
  return entryChannel(t, input.repoId).name;
}
