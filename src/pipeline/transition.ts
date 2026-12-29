import type { AuditRecorder } from '#audit/types.js';
import { findPackageById, updatePackageState } from '#db/repos/packages.js';
import type { Tx } from '#db/tx.js';
import { LockmasterError } from '#domain/errors.js';
import { nextState } from './state.js';
import type { PackageState } from './state.types.js';
import type { TransitionInput } from './transition.types.js';

// Seule voie de changement d'état d'un paquet (docs/04 §1, S1, S7) : l'état est relu dans la transaction
// de l'appelant, la table pure décide, la mise à jour est conditionnelle à l'état relu et l'entrée
// d'audit `pkg.state` est écrite dans la même transaction (invariant 9). Une transition interdite lève
// PKG_STATE_CONFLICT sans rien écrire : une approbation déjà traitée ne se rejoue pas.

function conflict(): LockmasterError {
  return new LockmasterError('PKG_STATE_CONFLICT', 'transition d état interdite pour ce paquet');
}

export function transitionPackage(t: Tx, recorder: AuditRecorder, input: TransitionInput): PackageState {
  const current = findPackageById(t, input.packageId);
  if (current === undefined) throw new LockmasterError('PKG_NOT_FOUND', 'paquet inconnu');
  const to = nextState(current.state, input.event, input.rejection);
  if (to === null) throw conflict();
  if (!updatePackageState(t, { id: input.packageId, from: current.state, to, now: input.now })) throw conflict();
  recorder.record(t, {
    at: input.now,
    actor: input.actor,
    ip: input.ip ?? null,
    action: 'pkg.state',
    target: input.packageId,
    details: { ...input.details, from: current.state, to, event: input.event },
  });
  return to;
}
