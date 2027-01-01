import type { Tx } from '#db/tx.js';
import { recordedAddress } from '#net/client-address.js';
import type { IdentityCaller, IdentityDeps, IdentityStep } from './identity.types.js';

// Audit des changements d'identité, toujours dans leur transaction (invariant 9).

/** Auteur écrit dans l'audit : compte, `token:<id>` ou `cli:<utilisateur système>`. */
export function auditActor(caller: IdentityCaller): string {
  if (caller.kind === 'cli') return caller.actor;
  return caller.kind === 'token' ? `token:${caller.tokenId}` : caller.accountId;
}

export function stepOf(t: Tx, deps: IdentityDeps, caller: IdentityCaller): IdentityStep {
  const ip = caller.kind === 'cli' ? null : recordedAddress(caller.ip);
  return { t, deps, now: deps.clock.now().getTime(), actor: auditActor(caller), ip };
}

/** Entrée d'audit d'un changement ; elle cite la demande à 4 yeux qui l'a permis, s'il y en a une. */
export function recordChange(
  step: IdentityStep,
  action: string,
  target: string,
  details: Record<string, unknown>,
): void {
  const { t, deps, now, actor, ip, requestId } = step;
  const traced = requestId === undefined ? details : { ...details, requestId };
  deps.recorder.record(t, { at: now, actor, ip, action, target, details: traced });
}
