import { setPasswordSetBy, updatePasswordHash } from '#db/repos/accounts.js';
import type { Tx } from '#db/tx.js';
import { recordedAddress } from '#net/client-address.js';
import type { HolderPassword, HolderPasswordDeps } from './holder-password.types.js';
import { closeRequestsOf } from './identity/requester-requests.js';

// Mot de passe changé par le titulaire (SEC-18). C'est la seule voie, avec la CLI, qui rend à un compte créé par un
// admin le droit de recevoir un rôle admin, maintainer ou de secours.

/**
 * Enregistre le nouveau mot de passe dans la transaction `t` et clôt les demandes à 4 yeux que le compte avait
 * ouvertes. L'appelant a vérifié la preuve ; il révoque les sessions et jetons et écrit l'audit du changement.
 */
export function setHolderPassword(t: Tx, deps: HolderPasswordDeps, change: HolderPassword): void {
  const { accountId, passwordHash, proof } = change;
  updatePasswordHash(t, accountId, passwordHash);
  if (proof === 'current_password') setPasswordSetBy(t, accountId, null);
  const { recorder, clock, ip } = deps;
  const step = { t, deps: { recorder }, now: clock.now().getTime(), actor: accountId, ip: recordedAddress(ip) };
  closeRequestsOf(step, accountId);
}
